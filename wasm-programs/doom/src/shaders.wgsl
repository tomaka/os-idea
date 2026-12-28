// Draws the screen of the game, which is an image where each pixel is an index in a palette.

struct Screen {
    // Four pixels per item, starting with the lowest bits.
    pixels: array<u32, 16000>,
    // Red, green, blue, and alpha, starting with the lowest bits.
    palette: array<u32, 256>,
}

@group(0) @binding(0) var<storage, read> screen: Screen;

struct VertexOutput {
    @builtin(position) position: vec4<f32>,
    // Between 0.0 and 1.0 within the visible area, starting from the top left corner.
    @location(0) coordinates: vec2<f32>,
}

// Single triangle that covers the entire target.
@vertex
fn vertex_main(@builtin(vertex_index) index: u32) -> VertexOutput {
    var out: VertexOutput;
    out.coordinates = vec2<f32>(f32(index & 1u), f32(index >> 1u)) * 2.0;
    out.position = vec4<f32>(out.coordinates * 2.0 - 1.0, 0.0, 1.0);
    return out;
}

@fragment
fn fragment_main(in: VertexOutput) -> @location(0) vec4<f32> {
    let position = min(vec2<u32>(in.coordinates * vec2<f32>(320.0, 200.0)), vec2<u32>(319u, 199u));
    let index = position.y * 320u + position.x;
    let color = (screen.pixels[index / 4u] >> (index % 4u * 8u)) & 0xffu;
    return unpack4x8unorm(screen.palette[color]);
}
