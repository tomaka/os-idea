// Copyright 2026  Pierre Krieger

//! Execution of the messages that the clients send on the `vulkan` interface.
//!
//! The objects of the clients are created on the device of the compositor, and the clients see the
//! same identifiers as the ones that the system has chosen. As these identifiers are easy to guess,
//! every message is entirely decoded in order to check that all the objects that it mentions belong
//! to the client that has sent it.
//!
//! Devices and swapchains don't exist from the point of view of the system. Their identifiers are
//! chosen by this module, and start at [`FIRST_VIRTUAL_ID`] in order to not conflict with the ones
//! of the system.
//!
//! The images of a swapchain are regular images that are drawn in the window of the client:
//!
//! - When the client presents an image, a timeline semaphore is signaled after the semaphores that
//!   the client asks to wait for. The image is ignored until this semaphore is signaled, so that a
//!   client that is slow to draw doesn't slow down the compositor.
//! - The image is then shown for at least one frame of the compositor, as the only present mode is
//!   `VK_PRESENT_MODE_FIFO_KHR`.
//! - The image is available again once the compositor has finished drawing the first frame that
//!   shows a more recent image.

use crate::{
    PendingRequests,
    gpu::Gpu,
    renderer::{Content, create_semaphore, entire_color_image},
    request, vulkan,
    windows::{BAR_HEIGHT, TITLE_BAR_HEIGHT},
};
use alloc::{
    collections::{BTreeMap, BTreeSet, VecDeque},
    vec::Vec,
};

/// Identifier of the first device or swapchain created by a client. The system would need centuries
/// to reach it.
const FIRST_VIRTUAL_ID: u64 = 1 << 63;

/// `VK_ERROR_VALIDATION_FAILED_EXT`
const VALIDATION_FAILED: i64 = -1_000_011_001;

/// `VK_ERROR_OUT_OF_DATE_KHR`
const OUT_OF_DATE: i64 = -1_000_001_004;

/// State of all the clients.
pub struct Clients {
    gpu: Gpu,
    /// See [`crate::renderer::Renderer::content_layout`].
    content_layout: vulkan::DescriptorSetLayout,
    /// Modes of the display that the clients see, by order of preference. The identifier of a mode
    /// is its index in this list.
    display_modes: Vec<vulkan::Extent2d>,
    /// Clients that have sent at least one request.
    clients: BTreeMap<[u8; 32], Client>,
    /// Identifier of the next device or swapchain.
    next_virtual_id: u64,
    /// `true` if [`Clients::next_contents`] would return something different.
    changed: bool,
    /// Images that are no longer shown, from the oldest to the newest.
    replaced_images: VecDeque<ReplacedImage>,
    /// See [`Clients::take_responses`].
    responses: Vec<Response>,
}

/// Response to a request of a client.
pub struct Response {
    /// Public key of the client that has sent the request.
    pub requester: [u8; 32],
    /// Identifier of the request.
    pub id: u32,
    /// The response, already encoded.
    pub message: Vec<u8>,
}

/// See [`Clients::clients`].
#[derive(Default)]
struct Client {
    /// Devices of the client, alongside with the queue families that they use.
    devices: BTreeMap<u64, BTreeSet<u32>>,
    /// All the objects of the client other than the devices and the swapchains.
    objects: BTreeMap<u64, Object>,
    /// Swapchains, from the oldest to the newest.
    swapchains: BTreeMap<u64, Swapchain>,
}

/// See [`Client::objects`].
struct Object {
    /// Device that the object was created with.
    device: u64,
    /// Descriptor pool or swapchain that the object is destroyed with, if any.
    parent: Option<u64>,
}

/// See [`Client::swapchains`].
struct Swapchain {
    /// Device that the swapchain was created with.
    device: u64,
    /// `true` if the client has replaced the swapchain with another one.
    retired: bool,
    /// Size of the images in pixels.
    size: [f32; 2],
    images: Vec<SwapchainImage>,
    /// Objects to destroy at the same time as the swapchain.
    objects: Vec<u64>,
    /// Timeline semaphore signaled when an image has been drawn by the client.
    ready: vulkan::Semaphore,
    /// Value of [`Swapchain::ready`] that corresponds to the last image presented.
    last_ready_value: u64,
    /// Requests that are waiting for an image to be available, from the oldest to the newest.
    waiting: VecDeque<AcquireRequest>,
    /// Images that the client has presented but might not have finished drawing, from the oldest to
    /// the newest, in the same format as [`Swapchain::queue`].
    presented: VecDeque<(usize, u64)>,
    /// Images that the client has finished drawing and that haven't been shown yet, from the oldest
    /// to the newest. Contains their index, and the value of [`Swapchain::ready`].
    queue: VecDeque<(usize, u64)>,
    /// Image shown in the window, in the same format as [`Swapchain::queue`].
    shown: Option<(usize, u64)>,
}

/// See [`Swapchain::images`].
struct SwapchainImage {
    descriptor_set: vulkan::DescriptorSet,
    state: ImageState,
}

/// See [`SwapchainImage::state`].
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
enum ImageState {
    /// The image can be acquired.
    Available,
    /// The client is using the image.
    Acquired,
    /// The image has been presented, and is or will be shown.
    Presented,
}

/// See [`Swapchain::waiting`].
struct AcquireRequest {
    /// Identifier of the request to answer.
    id: u32,
    semaphore: Option<vulkan::Semaphore>,
    fence: Option<vulkan::Fence>,
}

/// See [`Clients::replaced_images`].
struct ReplacedImage {
    client: [u8; 32],
    swapchain: u64,
    image: usize,
    /// Number of the first frame that doesn't show the image.
    frame: u64,
}

/// Request sent by this module.
pub enum PendingRequest {
    /// Request of a client. The response is sent to the client without being modified.
    Forwarded {
        client: [u8; 32],
        /// Identifier of the request of the client.
        id: u32,
        /// Which objects the response contains, if any.
        created: Option<CreatedObjects>,
    },
    /// Answered when the client has finished drawing an image.
    ImageReady {
        client: [u8; 32],
        swapchain: u64,
        /// Value of [`Swapchain::ready`].
        value: u64,
    },
    /// Signals the semaphore or the fence of an [`AcquireRequest`].
    ///
    /// An error can only be the consequence of an invalid usage by the client.
    SignalAcquired,
}

/// See [`PendingRequest::Forwarded`].
pub struct CreatedObjects {
    /// Device that the objects are created with, from the point of view of the client.
    device: u64,
    /// See [`Object::parent`].
    parent: Option<u64>,
    /// Extracts the identifiers of the objects from the response. Returns an empty list if the
    /// response is an error.
    identifiers: fn(&[u8]) -> Vec<u64>,
}

impl Clients {
    /// Initializes a new [`Clients`] without any client.
    pub fn new(gpu: Gpu, content_layout: vulkan::DescriptorSetLayout) -> Self {
        let [screen_width, screen_height] = gpu.screen_size;
        let mut display_modes = [
            (640u16, 480u16),
            (800, 600),
            (1024, 768),
            (1280, 720),
            (1280, 960),
            (1600, 900),
            (1600, 1200),
            (1920, 1080),
            (2560, 1440),
        ]
        .into_iter()
        .filter(|(width, height)| {
            f32::from(*width) <= screen_width
                && f32::from(*height) + TITLE_BAR_HEIGHT + BAR_HEIGHT <= screen_height
        })
        .collect::<Vec<_>>();
        // The preferred mode is the largest one that leaves some space around the window.
        if let Some(preferred) = display_modes.iter().rposition(|(width, height)| {
            f32::from(*width) <= screen_width * 0.75 && f32::from(*height) <= screen_height * 0.75
        }) {
            display_modes[..=preferred].rotate_right(1);
        }
        let mut display_modes = display_modes
            .into_iter()
            .map(|(width, height)| vulkan::Extent2d {
                width: u32::from(width),
                height: u32::from(height),
            })
            .collect::<Vec<_>>();
        if display_modes.is_empty() {
            display_modes.push(gpu.screen_extent.clone());
        }

        Clients {
            gpu,
            content_layout,
            display_modes,
            clients: BTreeMap::new(),
            next_virtual_id: FIRST_VIRTUAL_ID,
            changed: false,
            replaced_images: VecDeque::new(),
            responses: Vec::new(),
        }
    }

    /// Returns the responses that must be sent to the clients, in the order in which they must be
    /// sent.
    #[inline]
    pub fn take_responses(&mut self) -> Vec<Response> {
        core::mem::take(&mut self.responses)
    }

    /// Returns `true` if [`Clients::next_contents`] would return something different from the last
    /// time.
    #[inline]
    pub fn has_changed(&self) -> bool {
        self.changed
    }

    /// Returns what each client shows in its window. Clients that have nothing to show aren't in
    /// the list.
    ///
    /// Each call moves on to the next image of each client. `frame` is the number of the frame that
    /// is going to be drawn.
    pub fn next_contents(&mut self, frame: u64) -> BTreeMap<[u8; 32], Content> {
        self.changed = false;
        let mut contents = BTreeMap::new();
        for (key, client) in &mut self.clients {
            // Only the most recent swapchain that has something to show is visible.
            let Some((swapchain_id, swapchain)) =
                client.swapchains.iter_mut().rev().find(|(_, swapchain)| {
                    swapchain.shown.is_some() || !swapchain.queue.is_empty()
                })
            else {
                continue;
            };
            if let Some(next) = swapchain.queue.pop_front()
                && let Some((image, _)) = swapchain.shown.replace(next)
            {
                self.replaced_images.push_back(ReplacedImage {
                    client: *key,
                    swapchain: *swapchain_id,
                    image,
                    frame,
                });
            }
            if !swapchain.queue.is_empty() {
                self.changed = true;
            }
            let Some((image, value)) = swapchain.shown else {
                // Either there was already one, or it comes from the queue.
                unreachable!()
            };
            contents.insert(
                *key,
                Content {
                    size: swapchain.size,
                    descriptor_set: swapchain.images[image].descriptor_set.clone(),
                    ready: (swapchain.ready.clone(), value),
                },
            );
        }
        contents
    }

    /// Must be called when the GPU has finished drawing a frame of the compositor.
    pub fn on_frame_finished(&mut self, frame: u64, requests: &mut PendingRequests) {
        while let Some(replaced) = self.replaced_images.pop_front_if(|r| r.frame <= frame) {
            // The swapchain might have been destroyed in the meantime.
            if let Some(swapchain) = self
                .clients
                .get_mut(&replaced.client)
                .and_then(|client| client.swapchains.get_mut(&replaced.swapchain))
            {
                swapchain.images[replaced.image].state = ImageState::Available;
                swapchain.answer_acquire_requests(
                    &replaced.client,
                    &self.gpu,
                    requests,
                    &mut self.responses,
                );
            }
        }
    }

    /// Must be called when a client has terminated. Destroys everything that it has created.
    pub fn client_terminated(&mut self, client: &[u8; 32]) {
        let Some(mut client) = self.clients.remove(client) else {
            return;
        };
        for (_, swapchain) in core::mem::take(&mut client.swapchains) {
            swapchain.destroy();
        }
        for (object, Object { parent, .. }) in client.objects {
            // The other ones are destroyed at the same time as their parent.
            if parent.is_none() {
                vulkan::emit_destroy_notification(&vulkan::DestroyNotification { tag: (), object });
            }
        }
        self.changed = true;
    }

    /// Must be called when a client sends a notification. Invalid notifications are ignored.
    pub fn on_notification(&mut self, client_key: &[u8; 32], message: &[u8]) {
        let (Ok(vulkan::DestroyNotification { object: id, .. }), Some(client)) = (
            vulkan::DestroyNotification::decode(message),
            self.clients.get_mut(client_key),
        ) else {
            return;
        };

        if client.devices.remove(&id).is_some() {
            for (_, swapchain) in client
                .swapchains
                .extract_if(.., |_, swapchain| swapchain.device == id)
            {
                for request in &swapchain.waiting {
                    self.responses
                        .push(error_response(client_key, request.id, OUT_OF_DATE));
                }
                swapchain.destroy();
            }
            for (object, Object { parent, .. }) in client
                .objects
                .extract_if(.., |_, object| object.device == id)
            {
                if parent.is_none() {
                    vulkan::emit_destroy_notification(&vulkan::DestroyNotification {
                        tag: (),
                        object,
                    });
                }
            }
            self.changed = true;
        } else if let Some(swapchain) = client.swapchains.remove(&id) {
            for request in &swapchain.waiting {
                self.responses
                    .push(error_response(client_key, request.id, OUT_OF_DATE));
            }
            client.objects.retain(|_, object| object.parent != Some(id));
            swapchain.destroy();
            self.changed = true;
        } else if client.objects.get(&id).is_some_and(|object| {
            // The images of a swapchain can't be destroyed individually.
            object.parent.is_none_or(|parent| parent < FIRST_VIRTUAL_ID)
        }) {
            client.objects.remove(&id);
            client.objects.retain(|_, object| object.parent != Some(id));
            vulkan::emit_destroy_notification(&vulkan::DestroyNotification {
                tag: (),
                object: id,
            });
        }
    }

    /// Must be called when a client sends a request. The request is always answered, either
    /// immediately or later. See [`Clients::take_responses`].
    pub fn on_request(
        &mut self,
        client: [u8; 32],
        id: u32,
        message: &[u8],
        requests: &mut PendingRequests,
    ) {
        match self.execute(client, id, message, requests) {
            Ok(Some(message)) => self.responses.push(Response {
                requester: client,
                id,
                message,
            }),
            Ok(None) => {}
            Err(err) => self.responses.push(error_response(&client, id, err)),
        }
    }

    /// Must be called with the response to a request sent by this module.
    pub fn on_response(&mut self, request: PendingRequest, response: &[u8]) {
        match request {
            PendingRequest::Forwarded {
                client: client_key,
                id,
                created,
            } => {
                if let Some(CreatedObjects {
                    device,
                    parent,
                    identifiers,
                }) = created
                {
                    // The client, the device, or the parent might have been destroyed in the
                    // meantime.
                    let mut client = self.clients.get_mut(&client_key).filter(|client| {
                        client.devices.contains_key(&device)
                            && parent.is_none_or(|parent| client.objects.contains_key(&parent))
                    });
                    for object in identifiers(response) {
                        if let Some(client) = &mut client {
                            client.objects.insert(object, Object { device, parent });
                        } else {
                            vulkan::emit_destroy_notification(&vulkan::DestroyNotification {
                                tag: (),
                                object,
                            });
                        }
                    }
                }
                self.responses.push(Response {
                    requester: client_key,
                    id,
                    message: response.to_vec(),
                });
            }
            PendingRequest::ImageReady {
                client,
                swapchain,
                value,
            } => {
                // If there is an error, the image is never shown.
                if matches!(
                    vulkan::WaitSemaphoresResponse::decode(response),
                    Ok(vulkan::WaitSemaphoresResponse::Success(_))
                ) && let Some(swapchain) = self
                    .clients
                    .get_mut(&client)
                    .and_then(|client| client.swapchains.get_mut(&swapchain))
                {
                    // The responses don't necessarily arrive in order, but the images are always
                    // ready in order.
                    while let Some(image) = swapchain
                        .presented
                        .pop_front_if(|(_, image_value)| *image_value <= value)
                    {
                        swapchain.queue.push_back(image);
                    }
                    self.changed = true;
                }
            }
            PendingRequest::SignalAcquired => {}
        }
    }

    /// Executes a request. Returns the response, or `None` if it will be sent later. Returns the
    /// `VkResult` in case of error.
    fn execute(
        &mut self,
        client_key: [u8; 32],
        id: u32,
        message: &[u8],
        requests: &mut PendingRequests,
    ) -> Result<Option<Vec<u8>>, i64> {
        let client = self.clients.entry(client_key).or_default();

        /// If the message is of the given type, checks the objects that it uses, sends it to the
        /// system, and returns.
        macro_rules! forward {
            ($request:ident, $emit:ident, |$message:ident| $objects:expr) => {
                if let Ok($message) = vulkan::$request::decode(message) {
                    client.check_objects($objects)?;
                    vulkan::$emit(
                        requests.insert(crate::PendingRequest::Client(PendingRequest::Forwarded {
                            client: client_key,
                            id,
                            created: None,
                        })),
                        &$message,
                    );
                    return Ok(None);
                }
            };
        }

        /// Same as `forward`, for the messages that have a `device` field and whose response
        /// contains a new object.
        macro_rules! create {
            ($request:ident, $emit:ident, |$message:ident| $objects:expr,
             $response:ident :: $variant:ident, $field:ident) => {
                if let Ok(mut $message) = vulkan::$request::decode(message) {
                    client.check_objects($objects)?;
                    let device = $message.device.0;
                    if !client.devices.contains_key(&device) {
                        return Err(VALIDATION_FAILED);
                    }
                    $message.device = self.gpu.device.clone();
                    vulkan::$emit(
                        requests.insert(crate::PendingRequest::Client(PendingRequest::Forwarded {
                            client: client_key,
                            id,
                            created: Some(CreatedObjects {
                                device,
                                parent: None,
                                identifiers: |response| match vulkan::$response::decode(response) {
                                    Ok(vulkan::$response::$variant(created)) => {
                                        vec![created.$field.0]
                                    }
                                    _ => Vec::new(),
                                },
                            }),
                        })),
                        &$message,
                    );
                    return Ok(None);
                }
            };
        }

        // The most frequent requests are first.
        forward!(
            FlushMemoryRequest,
            emit_flush_memory_request_with_id,
            |request| request.memory_ranges.iter().map(|range| range.memory.0)
        );
        forward!(
            InvalidateMemoryRequest,
            emit_invalidate_memory_request_with_id,
            |request| request.memory_ranges.iter().map(|range| range.memory.0)
        );
        forward!(
            WaitForFencesRequest,
            emit_wait_for_fences_request_with_id,
            |request| request.fences.iter().map(|fence| fence.0)
        );
        forward!(
            ResetFencesRequest,
            emit_reset_fences_request_with_id,
            |request| request.fences.iter().map(|fence| fence.0)
        );
        forward!(
            WaitSemaphoresRequest,
            emit_wait_semaphores_request_with_id,
            |request| request.semaphores.iter().map(|wait| wait.semaphore.0)
        );

        if let Ok(mut request) = vulkan::QueueSubmitRequest::decode(message) {
            client.check_queue(
                &request.device,
                request.queue_family_index,
                request.queue_index,
            )?;
            client.check_objects(
                request
                    .submits
                    .iter()
                    .flat_map(|submit| {
                        submit
                            .wait_semaphores
                            .iter()
                            .chain(&submit.signal_semaphores)
                            .map(|semaphore| semaphore.semaphore.0)
                            .chain(submit.command_buffers.iter().map(|buffer| buffer.0))
                    })
                    .chain(request.fence.iter().map(|fence| fence.0)),
            )?;
            request.device = self.gpu.device.clone();
            vulkan::emit_queue_submit_request_with_id(
                requests.insert(crate::PendingRequest::Client(PendingRequest::Forwarded {
                    client: client_key,
                    id,
                    created: None,
                })),
                &request,
            );
            return Ok(None);
        }

        if let Ok(request) = vulkan::AcquireNextImageRequest::decode(message) {
            client.check_objects(
                request
                    .semaphore
                    .iter()
                    .map(|semaphore| semaphore.0)
                    .chain(request.fence.iter().map(|fence| fence.0)),
            )?;
            let swapchain = client
                .swapchains
                .get_mut(&request.swapchain.0)
                .ok_or(VALIDATION_FAILED)?;
            if swapchain.retired {
                return Err(OUT_OF_DATE);
            }
            swapchain.waiting.push_back(AcquireRequest {
                id,
                semaphore: request.semaphore,
                fence: request.fence,
            });
            swapchain.answer_acquire_requests(
                &client_key,
                &self.gpu,
                requests,
                &mut self.responses,
            );
            return Ok(None);
        }

        if let Ok(request) = vulkan::QueuePresentRequest::decode(message) {
            client.check_queue(
                &request.device,
                request.queue_family_index,
                request.queue_index,
            )?;
            client.check_objects(request.wait_semaphores.iter().map(|semaphore| semaphore.0))?;
            let swapchain = client
                .swapchains
                .get_mut(&request.swapchain.0)
                .filter(|swapchain| swapchain.device == request.device.0)
                .ok_or(VALIDATION_FAILED)?;
            let image_index =
                usize::try_from(request.image_index).map_err(|_| VALIDATION_FAILED)?;
            let image = swapchain
                .images
                .get_mut(image_index)
                .filter(|image| image.state == ImageState::Acquired)
                .ok_or(VALIDATION_FAILED)?;
            image.state = ImageState::Presented;
            swapchain.last_ready_value += 1;
            let value = swapchain.last_ready_value;
            swapchain.presented.push_back((image_index, value));
            // The response has the same format as the one that the client expects.
            vulkan::emit_queue_submit_request_with_id(
                requests.insert(crate::PendingRequest::Client(PendingRequest::Forwarded {
                    client: client_key,
                    id,
                    created: None,
                })),
                &vulkan::QueueSubmitRequest {
                    tag: (),
                    device: self.gpu.device.clone(),
                    queue_family_index: request.queue_family_index,
                    queue_index: 0,
                    submits: vec![vulkan::SubmitInfo {
                        wait_semaphores: request
                            .wait_semaphores
                            .into_iter()
                            .map(|semaphore| vulkan::SemaphoreSubmitInfo {
                                semaphore,
                                value: 0,
                                // VK_PIPELINE_STAGE_ALL_COMMANDS_BIT
                                stage_mask: vulkan::PipelineStageFlags(0x10000),
                            })
                            .collect::<Vec<_>>(),
                        command_buffers: vec![],
                        signal_semaphores: vec![vulkan::SemaphoreSubmitInfo {
                            semaphore: swapchain.ready.clone(),
                            value,
                            stage_mask: vulkan::PipelineStageFlags(0x10000),
                        }],
                    }],
                    fence: None,
                },
            );
            vulkan::emit_wait_semaphores_request_with_id(
                requests.insert(crate::PendingRequest::Client(PendingRequest::ImageReady {
                    client: client_key,
                    swapchain: request.swapchain.0,
                    value,
                })),
                &vulkan::WaitSemaphoresRequest {
                    tag: (),
                    semaphores: vec![vulkan::SemaphoreWait {
                        semaphore: swapchain.ready.clone(),
                        value,
                    }],
                    wait_all: true,
                    timeout: u64::MAX,
                },
            );
            return Ok(None);
        }

        if let Ok(mut request) = vulkan::CreateCommandBufferRequest::decode(message) {
            let mut objects = Vec::new();
            for command in &mut request.commands {
                process_command(command, &mut objects);
            }
            client.check_objects(objects.into_iter())?;
            let device = request.device.0;
            if !client.devices.contains_key(&device) {
                return Err(VALIDATION_FAILED);
            }
            request.device = self.gpu.device.clone();
            vulkan::emit_create_command_buffer_request_with_id(
                requests.insert(crate::PendingRequest::Client(PendingRequest::Forwarded {
                    client: client_key,
                    id,
                    created: Some(CreatedObjects {
                        device,
                        parent: None,
                        identifiers: |response| match vulkan::CreateCommandBufferResponse::decode(
                            response,
                        ) {
                            Ok(vulkan::CreateCommandBufferResponse::CommandBufferCreated(
                                created,
                            )) => vec![created.command_buffer.0],
                            _ => Vec::new(),
                        },
                    }),
                })),
                &request,
            );
            return Ok(None);
        }

        create!(
            AllocateMemoryRequest,
            emit_allocate_memory_request_with_id,
            |request| core::iter::empty(),
            AllocateMemoryResponse::MemoryAllocated,
            memory
        );
        create!(
            CreateBufferRequest,
            emit_create_buffer_request_with_id,
            |request| core::iter::empty(),
            CreateBufferResponse::BufferCreated,
            buffer
        );
        create!(
            CreateImageRequest,
            emit_create_image_request_with_id,
            |request| core::iter::empty(),
            CreateImageResponse::ImageCreated,
            image
        );
        forward!(
            BindBufferMemoryRequest,
            emit_bind_buffer_memory_request_with_id,
            |request| [request.buffer.0, request.memory.0].into_iter()
        );
        forward!(
            BindImageMemoryRequest,
            emit_bind_image_memory_request_with_id,
            |request| [request.image.0, request.memory.0].into_iter()
        );
        forward!(
            GetImageSubresourceLayoutRequest,
            emit_get_image_subresource_layout_request_with_id,
            |request| [request.image.0].into_iter()
        );
        create!(
            CreateBufferViewRequest,
            emit_create_buffer_view_request_with_id,
            |request| [request.buffer.0].into_iter(),
            CreateBufferViewResponse::BufferViewCreated,
            buffer_view
        );
        create!(
            CreateImageViewRequest,
            emit_create_image_view_request_with_id,
            |request| [request.image.0].into_iter(),
            CreateImageViewResponse::ImageViewCreated,
            image_view
        );
        create!(
            CreateSamplerRequest,
            emit_create_sampler_request_with_id,
            |request| core::iter::empty(),
            CreateSamplerResponse::SamplerCreated,
            sampler
        );
        create!(
            CreateShaderModuleRequest,
            emit_create_shader_module_request_with_id,
            |request| core::iter::empty(),
            CreateShaderModuleResponse::ShaderModuleCreated,
            shader_module
        );
        create!(
            CreateDescriptorSetLayoutRequest,
            emit_create_descriptor_set_layout_request_with_id,
            |request| request
                .bindings
                .iter()
                .flat_map(|binding| binding.immutable_samplers.iter().map(|sampler| sampler.0)),
            CreateDescriptorSetLayoutResponse::DescriptorSetLayoutCreated,
            descriptor_set_layout
        );
        create!(
            CreateDescriptorPoolRequest,
            emit_create_descriptor_pool_request_with_id,
            |request| core::iter::empty(),
            CreateDescriptorPoolResponse::DescriptorPoolCreated,
            descriptor_pool
        );
        if let Ok(request) = vulkan::AllocateDescriptorSetsRequest::decode(message) {
            let vulkan::DescriptorPool(pool) = request.descriptor_pool;
            client.check_objects(request.descriptor_sets.iter().map(|set| set.layout.0))?;
            let device = client.objects.get(&pool).ok_or(VALIDATION_FAILED)?.device;
            vulkan::emit_allocate_descriptor_sets_request_with_id(
                requests.insert(crate::PendingRequest::Client(PendingRequest::Forwarded {
                    client: client_key,
                    id,
                    created: Some(CreatedObjects {
                        device,
                        parent: Some(pool),
                        identifiers: |response| {
                            match vulkan::AllocateDescriptorSetsResponse::decode(response) {
                                Ok(
                                    vulkan::AllocateDescriptorSetsResponse::DescriptorSetsAllocated(
                                        allocated,
                                    ),
                                ) => allocated
                                    .descriptor_sets
                                    .into_iter()
                                    .map(|vulkan::DescriptorSet(id)| id)
                                    .collect::<Vec<_>>(),
                                _ => Vec::new(),
                            }
                        },
                    }),
                })),
                &request,
            );
            return Ok(None);
        }
        if let Ok(request) = vulkan::UpdateDescriptorSetsRequest::decode(message) {
            let mut objects = Vec::new();
            for write in &request.descriptor_writes {
                objects.push(write.dst_set.0);
                match &write.descriptors {
                    vulkan::WriteDescriptorSetDescriptors::ImageDescriptors(images) => {
                        for image in &images.descriptors {
                            objects.extend(image.sampler.iter().map(|sampler| sampler.0));
                            objects.extend(image.image_view.iter().map(|view| view.0));
                        }
                    }
                    vulkan::WriteDescriptorSetDescriptors::BufferDescriptors(buffers) => {
                        objects.extend(buffers.descriptors.iter().map(|buffer| buffer.buffer.0));
                    }
                    vulkan::WriteDescriptorSetDescriptors::TexelBufferDescriptors(views) => {
                        objects.extend(views.descriptors.iter().map(|view| view.0));
                    }
                }
            }
            client.check_objects(objects.into_iter())?;
            vulkan::emit_update_descriptor_sets_request_with_id(
                requests.insert(crate::PendingRequest::Client(PendingRequest::Forwarded {
                    client: client_key,
                    id,
                    created: None,
                })),
                &request,
            );
            return Ok(None);
        }
        create!(
            CreatePipelineLayoutRequest,
            emit_create_pipeline_layout_request_with_id,
            |request| request.set_layouts.iter().map(|layout| layout.0),
            CreatePipelineLayoutResponse::PipelineLayoutCreated,
            pipeline_layout
        );
        create!(
            CreateGraphicsPipelineRequest,
            emit_create_graphics_pipeline_request_with_id,
            |request| request
                .stages
                .iter()
                .map(|stage| stage.module.0)
                .chain([request.layout.0]),
            CreateGraphicsPipelineResponse::PipelineCreated,
            pipeline
        );
        create!(
            CreateComputePipelineRequest,
            emit_create_compute_pipeline_request_with_id,
            |request| [request.stage.module.0, request.layout.0].into_iter(),
            CreateComputePipelineResponse::PipelineCreated,
            pipeline
        );
        create!(
            CreateQueryPoolRequest,
            emit_create_query_pool_request_with_id,
            |request| core::iter::empty(),
            CreateQueryPoolResponse::QueryPoolCreated,
            query_pool
        );
        forward!(
            GetQueryPoolResultsRequest,
            emit_get_query_pool_results_request_with_id,
            |request| [request.query_pool.0].into_iter()
        );
        create!(
            CreateFenceRequest,
            emit_create_fence_request_with_id,
            |request| core::iter::empty(),
            CreateFenceResponse::FenceCreated,
            fence
        );
        create!(
            CreateSemaphoreRequest,
            emit_create_semaphore_request_with_id,
            |request| core::iter::empty(),
            CreateSemaphoreResponse::SemaphoreCreated,
            semaphore
        );
        forward!(
            GetSemaphoreCounterValueRequest,
            emit_get_semaphore_counter_value_request_with_id,
            |request| [request.semaphore.0].into_iter()
        );
        forward!(
            SignalSemaphoreRequest,
            emit_signal_semaphore_request_with_id,
            |request| [request.semaphore.0].into_iter()
        );

        // There is a single physical device, whose index is the same as for the system. The system
        // has more physical devices, but the clients can't use them.
        if vulkan::EnumeratePhysicalDevicesRequest::decode(message).is_ok() {
            return Ok(Some(self.gpu.physical_devices.clone()));
        }
        if let Ok(request) = vulkan::GetFormatPropertiesRequest::decode(message)
            && request.physical_device.0 != 0
        {
            return Err(VALIDATION_FAILED);
        }
        forward!(
            GetFormatPropertiesRequest,
            emit_get_format_properties_request_with_id,
            |request| core::iter::empty()
        );
        if let Ok(request) = vulkan::GetImageFormatPropertiesRequest::decode(message)
            && request.physical_device.0 != 0
        {
            return Err(VALIDATION_FAILED);
        }
        forward!(
            GetImageFormatPropertiesRequest,
            emit_get_image_format_properties_request_with_id,
            |request| core::iter::empty()
        );
        if let Ok(request) = vulkan::CreateDeviceRequest::decode(message) {
            let families = request
                .queues
                .iter()
                .map(|queue| queue.queue_family_index)
                .collect::<BTreeSet<_>>();
            if request.physical_device.0 != 0
                || families.len() != request.queues.len()
                || families
                    .iter()
                    .any(|family| *family >= self.gpu.num_queue_families)
                || request
                    .queues
                    .iter()
                    .any(|queue| queue.queue_priorities.len() != 1)
            {
                return Err(VALIDATION_FAILED);
            }
            if request
                .enabled_features
                .iter()
                .any(|feature| !self.gpu.features.contains(*feature))
            {
                return Err(-8); // VK_ERROR_FEATURE_NOT_PRESENT
            }
            let device = self.next_virtual_id;
            self.next_virtual_id += 1;
            client.devices.insert(device, families);
            let mut response = Vec::new();
            vulkan::DeviceCreated {
                tag: (),
                device: vulkan::Device(device),
            }
            .encode_into(|bytes| response.extend_from_slice(bytes));
            return Ok(Some(response));
        }

        if let Ok(request) = vulkan::EnumerateDisplaysRequest::decode(message) {
            if request.physical_device.0 != 0 {
                return Err(VALIDATION_FAILED);
            }
            let mut response = Vec::new();
            vulkan::Displays {
                tag: (),
                displays: vec![vulkan::DisplayProperties {
                    display_name: "Window",
                    // It depends on the mode, contrary to a monitor.
                    // TODO: provide the size of the pixels of the screen
                    physical_dimensions: vulkan::Extent2d {
                        width: 0,
                        height: 0,
                    },
                    physical_resolution: self.display_modes[0].clone(),
                    modes: (0u32..)
                        .zip(&self.display_modes)
                        .map(|(index, extent)| vulkan::DisplayModeProperties {
                            display_mode: vulkan::DisplayMode(index),
                            visible_region: extent.clone(),
                            refresh_rate: self.gpu.refresh_rate,
                        })
                        .collect::<Vec<_>>(),
                }],
            }
            .encode_into(|bytes| response.extend_from_slice(bytes));
            return Ok(Some(response));
        }

        if let Ok(request) = vulkan::GetSwapchainCapabilitiesRequest::decode(message) {
            if request.physical_device.0 != 0
                || usize::try_from(request.display_mode.0)
                    .ok()
                    .and_then(|mode| self.display_modes.get(mode))
                    .is_none()
            {
                return Err(VALIDATION_FAILED);
            }
            let mut response = Vec::new();
            vulkan::SwapchainCapabilities {
                tag: (),
                min_image_count: 2,
                max_image_count: 8,
                // All the queue families can signal a semaphore.
                queue_family_indices: (0..self.gpu.num_queue_families).collect::<Vec<_>>(),
                ..self.gpu.capabilities.clone()
            }
            .encode_into(|bytes| response.extend_from_slice(bytes));
            return Ok(Some(response));
        }

        if let Ok(request) = vulkan::CreateSwapchainRequest::decode(message) {
            let mut queue_families = client
                .devices
                .get(&request.device.0)
                .ok_or(VALIDATION_FAILED)?
                .clone();
            queue_families.insert(self.gpu.queue_family_index);
            let extent = usize::try_from(request.display_mode.0)
                .ok()
                .and_then(|mode| self.display_modes.get(mode))
                .ok_or(VALIDATION_FAILED)?;
            if !self
                .gpu
                .capabilities
                .formats
                .contains(&request.image_format)
                || request.image_usage.0 == 0
                || request.image_usage.0 & !self.gpu.capabilities.supported_usage_flags.0 != 0
                || request.min_image_count > 8
            {
                return Err(VALIDATION_FAILED);
            }
            if let Some(old_swapchain) = &request.old_swapchain {
                let old_swapchain = client
                    .swapchains
                    .get_mut(&old_swapchain.0)
                    .ok_or(VALIDATION_FAILED)?;
                old_swapchain.retired = true;
                for request in old_swapchain.waiting.drain(..) {
                    self.responses
                        .push(error_response(&client_key, request.id, OUT_OF_DATE));
                }
            }

            let mut objects = Vec::new();
            let (swapchain, images) = match Swapchain::new(
                &self.gpu,
                &self.content_layout,
                extent,
                &request,
                // Transferring the ownership of the images would be the only alternative.
                if queue_families.len() >= 2 {
                    queue_families.into_iter().collect::<Vec<_>>()
                } else {
                    vec![]
                },
                &mut objects,
            ) {
                Ok((swapchain, images)) => (
                    Swapchain {
                        objects,
                        ..swapchain
                    },
                    images,
                ),
                Err(err) => {
                    for object in objects {
                        vulkan::emit_destroy_notification(&vulkan::DestroyNotification {
                            tag: (),
                            object,
                        });
                    }
                    return Err(err);
                }
            };
            let swapchain_id = self.next_virtual_id;
            self.next_virtual_id += 1;
            for image in &images {
                client.objects.insert(
                    image.0,
                    Object {
                        device: request.device.0,
                        parent: Some(swapchain_id),
                    },
                );
            }
            client.swapchains.insert(swapchain_id, swapchain);
            let mut response = Vec::new();
            vulkan::SwapchainCreated {
                tag: (),
                swapchain: vulkan::Swapchain(swapchain_id),
                images,
            }
            .encode_into(|bytes| response.extend_from_slice(bytes));
            return Ok(Some(response));
        }

        Err(VALIDATION_FAILED)
    }
}

impl Client {
    /// Returns an error if one of the objects doesn't belong to the client.
    fn check_objects(&self, mut objects: impl Iterator<Item = u64>) -> Result<(), i64> {
        if objects.all(|object| self.objects.contains_key(&object)) {
            Ok(())
        } else {
            Err(VALIDATION_FAILED)
        }
    }

    /// Returns an error if the queue doesn't exist from the point of view of the client.
    fn check_queue(
        &self,
        device: &vulkan::Device,
        family_index: u32,
        queue_index: u32,
    ) -> Result<(), i64> {
        // There is a single queue per family.
        if queue_index == 0
            && self
                .devices
                .get(&device.0)
                .is_some_and(|families| families.contains(&family_index))
        {
            Ok(())
        } else {
            Err(VALIDATION_FAILED)
        }
    }
}

impl Swapchain {
    /// Creates the images of a swapchain. Also returns the images themselves, in order.
    ///
    /// The objects that are created are added to `objects`. If an error is returned, the caller
    /// must destroy them. In case of success, they must be put in [`Swapchain::objects`], which is
    /// empty in the returned value.
    ///
    /// `queue_families` is the list of families that use the images if there are several of them,
    /// or an empty list.
    fn new(
        gpu: &Gpu,
        content_layout: &vulkan::DescriptorSetLayout,
        extent: &vulkan::Extent2d,
        request: &vulkan::CreateSwapchainRequest,
        queue_families: Vec<u32>,
        objects: &mut Vec<u64>,
    ) -> Result<(Self, Vec<vulkan::Image>), i64> {
        let num_images = request.min_image_count.max(2);
        let ready = create_semaphore(&gpu.device, Some(0))?;
        objects.push(ready.0);
        let descriptor_pool = request!(
            emit_create_descriptor_pool_request_with_id,
            CreateDescriptorPoolResponse::DescriptorPoolCreated,
            vulkan::CreateDescriptorPoolRequest {
                tag: (),
                device: gpu.device.clone(),
                max_sets: num_images,
                pool_sizes: vec![
                    vulkan::DescriptorPoolSize {
                        // VK_DESCRIPTOR_TYPE_SAMPLED_IMAGE
                        descriptor_type: vulkan::DescriptorType(2),
                        descriptor_count: num_images,
                    },
                    vulkan::DescriptorPoolSize {
                        descriptor_type: vulkan::DescriptorType(0), // VK_DESCRIPTOR_TYPE_SAMPLER
                        descriptor_count: num_images,
                    },
                ],
                update_after_bind: false,
            }
        )?
        .descriptor_pool;
        objects.push(descriptor_pool.0);
        let descriptor_sets = request!(
            emit_allocate_descriptor_sets_request_with_id,
            AllocateDescriptorSetsResponse::DescriptorSetsAllocated,
            vulkan::AllocateDescriptorSetsRequest {
                tag: (),
                descriptor_pool,
                descriptor_sets: (0..num_images)
                    .map(|_| vulkan::DescriptorSetAllocateInfo {
                        layout: content_layout.clone(),
                        variable_descriptor_count: 0,
                    })
                    .collect::<Vec<_>>(),
            }
        )?
        .descriptor_sets;

        let mut images = Vec::with_capacity(descriptor_sets.len());
        for descriptor_set in &descriptor_sets {
            let created = request!(
                emit_create_image_request_with_id,
                CreateImageResponse::ImageCreated,
                vulkan::CreateImageRequest {
                    tag: (),
                    device: gpu.device.clone(),
                    // VK_IMAGE_CREATE_MUTABLE_FORMAT_BIT, because of the image view below.
                    flags: vulkan::ImageCreateFlags(0x8),
                    image_type: vulkan::ImageType(1), // VK_IMAGE_TYPE_2D
                    format: request.image_format.clone(),
                    extent: vulkan::Extent3d {
                        width: extent.width,
                        height: extent.height,
                        depth: 1,
                    },
                    mip_levels: 1,
                    array_layers: 1,
                    samples: vulkan::SampleCount(1),
                    tiling: vulkan::ImageTiling(0), // VK_IMAGE_TILING_OPTIMAL
                    // VK_IMAGE_USAGE_SAMPLED_BIT
                    usage: vulkan::ImageUsageFlags(request.image_usage.0 | 0x4),
                    concurrent_queue_families: queue_families.clone(),
                    initial_layout: vulkan::ImageLayout(0), // VK_IMAGE_LAYOUT_UNDEFINED
                }
            )?;
            objects.push(created.image.0);
            let usable_types = (0u32..)
                .zip(&gpu.memory_types)
                .filter(|(index, _)| {
                    created.memory_requirements.memory_type_bits & (1 << index) != 0
                })
                .collect::<Vec<_>>();
            let Some((memory_type_index, _)) = usable_types
                .iter()
                // VK_MEMORY_PROPERTY_DEVICE_LOCAL_BIT
                .find(|(_, memory_type)| memory_type.property_flags & 0x1 != 0)
                .or_else(|| usable_types.first())
            else {
                // Vulkan guarantees that there is at least one.
                unreachable!()
            };
            let memory = request!(
                emit_allocate_memory_request_with_id,
                AllocateMemoryResponse::MemoryAllocated,
                vulkan::AllocateMemoryRequest {
                    tag: (),
                    device: gpu.device.clone(),
                    allocation_size: created.memory_requirements.size,
                    memory_type_index: *memory_type_index,
                }
            )?
            .memory;
            objects.push(memory.0);
            request!(
                emit_bind_image_memory_request_with_id,
                BindImageMemoryResponse::Success,
                vulkan::BindImageMemoryRequest {
                    tag: (),
                    image: created.image.clone(),
                    memory,
                    memory_offset: 0,
                }
            )?;
            let image_view = request!(
                emit_create_image_view_request_with_id,
                CreateImageViewResponse::ImageViewCreated,
                vulkan::CreateImageViewRequest {
                    tag: (),
                    device: gpu.device.clone(),
                    image: created.image.clone(),
                    view_type: vulkan::ImageViewType(1), // VK_IMAGE_VIEW_TYPE_2D
                    // The colors must not be converted when they are read, as the compositor
                    // doesn't convert them when it writes them.
                    format: vulkan::Format(match request.image_format.0 {
                        // VK_FORMAT_R8G8B8A8_SRGB to VK_FORMAT_R8G8B8A8_UNORM
                        43 => 37,
                        // VK_FORMAT_B8G8R8A8_SRGB to VK_FORMAT_B8G8R8A8_UNORM
                        50 => 44,
                        format => format,
                    }),
                    components: vulkan::ComponentMapping {
                        r: vulkan::ComponentSwizzle(0), // VK_COMPONENT_SWIZZLE_IDENTITY
                        g: vulkan::ComponentSwizzle(0),
                        b: vulkan::ComponentSwizzle(0),
                        a: vulkan::ComponentSwizzle(0),
                    },
                    subresource_range: entire_color_image(),
                }
            )?
            .image_view;
            objects.push(image_view.0);
            request!(
                emit_update_descriptor_sets_request_with_id,
                UpdateDescriptorSetsResponse::Success,
                vulkan::UpdateDescriptorSetsRequest {
                    tag: (),
                    descriptor_writes: vec![vulkan::WriteDescriptorSet {
                        dst_set: descriptor_set.clone(),
                        dst_binding: 0,
                        dst_array_element: 0,
                        descriptors: vulkan::WriteDescriptorSetDescriptors::ImageDescriptors(
                            vulkan::ImageDescriptors {
                                tag: (),
                                descriptors: vec![vulkan::DescriptorImageInfo {
                                    sampler: None,
                                    image_view: Some(image_view),
                                    image_layout: vulkan::ImageLayout(1), // VK_IMAGE_LAYOUT_GENERAL
                                }],
                            },
                        ),
                    }],
                }
            )?;
            images.push(created.image);
        }

        // All the modes are smaller than the screen, whose size fits in 16 bits.
        let (Ok(width), Ok(height)) = (u16::try_from(extent.width), u16::try_from(extent.height))
        else {
            unreachable!()
        };
        Ok((
            Swapchain {
                device: request.device.0,
                retired: false,
                size: [f32::from(width), f32::from(height)],
                images: descriptor_sets
                    .into_iter()
                    .map(|descriptor_set| SwapchainImage {
                        descriptor_set,
                        state: ImageState::Available,
                    })
                    .collect::<Vec<_>>(),
                objects: Vec::new(),
                ready,
                last_ready_value: 0,
                waiting: VecDeque::new(),
                presented: VecDeque::new(),
                queue: VecDeque::new(),
                shown: None,
            },
            images,
        ))
    }

    /// Destroys all the objects of the swapchain. They stay alive for as long as the GPU uses them.
    fn destroy(self) {
        for object in self.objects {
            vulkan::emit_destroy_notification(&vulkan::DestroyNotification { tag: (), object });
        }
    }

    /// Answers the requests for which an image is available, by adding responses to `responses`.
    fn answer_acquire_requests(
        &mut self,
        client: &[u8; 32],
        gpu: &Gpu,
        requests: &mut PendingRequests,
        responses: &mut Vec<Response>,
    ) {
        while let Some((image_index, image)) = (0u32..)
            .zip(&mut self.images)
            .find(|(_, image)| image.state == ImageState::Available)
            && let Some(request) = self.waiting.pop_front()
        {
            image.state = ImageState::Acquired;
            // The image can be written immediately, but there is no other way to signal a fence or
            // a binary semaphore than using a queue.
            if request.semaphore.is_some() || request.fence.is_some() {
                vulkan::emit_queue_submit_request_with_id(
                    requests.insert(crate::PendingRequest::Client(
                        PendingRequest::SignalAcquired,
                    )),
                    &vulkan::QueueSubmitRequest {
                        tag: (),
                        device: gpu.device.clone(),
                        queue_family_index: gpu.queue_family_index,
                        queue_index: gpu.queue_index,
                        submits: vec![vulkan::SubmitInfo {
                            wait_semaphores: vec![],
                            command_buffers: vec![],
                            signal_semaphores: request
                                .semaphore
                                .into_iter()
                                .map(|semaphore| vulkan::SemaphoreSubmitInfo {
                                    semaphore,
                                    value: 0,
                                    // VK_PIPELINE_STAGE_ALL_COMMANDS_BIT
                                    stage_mask: vulkan::PipelineStageFlags(0x10000),
                                })
                                .collect::<Vec<_>>(),
                        }],
                        fence: request.fence,
                    },
                );
            }
            let mut message = Vec::new();
            vulkan::NextImageAcquired {
                tag: (),
                image_index,
            }
            .encode_into(|bytes| message.extend_from_slice(bytes));
            responses.push(Response {
                requester: *client,
                id: request.id,
                message,
            });
        }
    }
}

/// Returns a response that contains an error.
fn error_response(client: &[u8; 32], id: u32, result: i64) -> Response {
    let mut message = Vec::new();
    vulkan::Error { tag: (), result }.encode_into(|bytes| message.extend_from_slice(bytes));
    Response {
        requester: *client,
        id,
        message,
    }
}

/// Adds to `objects` the identifiers of all the objects that a command uses.
///
/// Also replaces `VK_IMAGE_LAYOUT_PRESENT_SRC_KHR` with `VK_IMAGE_LAYOUT_GENERAL`, as the images of
/// the swapchains of the clients are regular images from the point of view of the system.
fn process_command(command: &mut vulkan::Command<'_>, objects: &mut Vec<u64>) {
    use vulkan::Command;
    match command {
        Command::BindPipelineCommand(command) => objects.push(command.pipeline.0),
        Command::BindDescriptorSetsCommand(command) => {
            objects.push(command.layout.0);
            objects.extend(command.descriptor_sets.iter().map(|set| set.0));
        }
        Command::BindVertexBuffersCommand(command) => {
            objects.extend(command.buffers.iter().map(|buffer| buffer.buffer.0));
        }
        Command::BindIndexBufferCommand(command) => objects.push(command.buffer.0),
        Command::PushConstantsCommand(command) => objects.push(command.layout.0),
        Command::BeginRenderingCommand(command) => {
            for attachment in command.color_attachments.iter().flatten() {
                objects.push(attachment.image_view.0);
                objects.extend(
                    attachment
                        .resolve
                        .iter()
                        .map(|resolve| resolve.image_view.0),
                );
            }
            for attachment in command
                .depth_attachment
                .iter()
                .chain(&command.stencil_attachment)
            {
                objects.push(attachment.image_view.0);
                objects.extend(
                    attachment
                        .resolve
                        .iter()
                        .map(|resolve| resolve.image_view.0),
                );
            }
        }
        Command::DrawIndirectCommand(command) => objects.push(command.buffer.0),
        Command::DrawIndexedIndirectCommand(command) => objects.push(command.buffer.0),
        Command::DispatchIndirectCommand(command) => objects.push(command.buffer.0),
        Command::CopyBufferCommand(command) => {
            objects.extend([command.src_buffer.0, command.dst_buffer.0]);
        }
        Command::CopyImageCommand(command) => {
            objects.extend([command.src_image.0, command.dst_image.0]);
        }
        Command::CopyBufferToImageCommand(command) => {
            objects.extend([command.src_buffer.0, command.dst_image.0]);
        }
        Command::CopyImageToBufferCommand(command) => {
            objects.extend([command.src_image.0, command.dst_buffer.0]);
        }
        Command::BlitImageCommand(command) => {
            objects.extend([command.src_image.0, command.dst_image.0]);
        }
        Command::ResolveImageCommand(command) => {
            objects.extend([command.src_image.0, command.dst_image.0]);
        }
        Command::UpdateBufferCommand(command) => objects.push(command.dst_buffer.0),
        Command::FillBufferCommand(command) => objects.push(command.dst_buffer.0),
        Command::ClearColorImageCommand(command) => objects.push(command.image.0),
        Command::ClearDepthStencilImageCommand(command) => objects.push(command.image.0),
        Command::PipelineBarrierCommand(command) => {
            objects.extend(
                command
                    .buffer_memory_barriers
                    .iter()
                    .map(|barrier| barrier.buffer.0),
            );
            for barrier in &mut command.image_memory_barriers {
                objects.push(barrier.image.0);
                for layout in [&mut barrier.old_layout, &mut barrier.new_layout] {
                    if layout.0 == 1_000_001_002 {
                        layout.0 = 1;
                    }
                }
            }
        }
        Command::BeginQueryCommand(command) => objects.push(command.query_pool.0),
        Command::EndQueryCommand(command) => objects.push(command.query_pool.0),
        Command::ResetQueryPoolCommand(command) => objects.push(command.query_pool.0),
        Command::WriteTimestampCommand(command) => objects.push(command.query_pool.0),
        Command::CopyQueryPoolResultsCommand(command) => {
            objects.extend([command.query_pool.0, command.dst_buffer.0]);
        }
        // Commands that don't use any object. They are listed so that new commands aren't
        // forgotten.
        Command::SetViewportCommand(_)
        | Command::SetScissorCommand(_)
        | Command::SetLineWidthCommand(_)
        | Command::SetDepthBiasCommand(_)
        | Command::SetBlendConstantsCommand(_)
        | Command::SetDepthBoundsCommand(_)
        | Command::SetStencilCompareMaskCommand(_)
        | Command::SetStencilWriteMaskCommand(_)
        | Command::SetStencilReferenceCommand(_)
        | Command::EndRenderingCommand(_)
        | Command::DrawCommand(_)
        | Command::DrawIndexedCommand(_)
        | Command::ClearAttachmentsCommand(_)
        | Command::DispatchCommand(_) => {}
    }
}
