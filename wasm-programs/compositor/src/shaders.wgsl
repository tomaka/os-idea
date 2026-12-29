// Draws rectangles, one per draw call. The colors aren't converted: they are in the same color
// space as the monitor.

struct Shape {
    // Position of the top left corner, then size, in pixels.
    rectangle: vec4<f32>,
    // Color at the top of the rectangle. The alpha component isn't premultiplied.
    top_color: vec4<f32>,
    // Color at the bottom of the rectangle.
    bottom_color: vec4<f32>,
    // Size in pixels of the screen.
    screen: vec2<f32>,
    // Radius in pixels of the two corners at the top, and of the two corners at the bottom.
    radii: vec2<f32>,
    // Distance in pixels over which the borders of the rectangle fade out. 1.0 for sharp borders.
    softness: f32,
}

var<immediate> shape: Shape;

@group(0) @binding(0) var content: texture_2d<f32>;
@group(0) @binding(1) var content_sampler: sampler;

struct VertexOutput {
    @builtin(position) position: vec4<f32>,
    // Position in pixels, relative to the top left corner of the rectangle.
    @location(0) local: vec2<f32>,
}

// Triangle strip that covers the rectangle and its borders.
@vertex
fn vertex_main(@builtin(vertex_index) index: u32) -> VertexOutput {
    let corner = vec2<f32>(f32(index & 1u), f32(index >> 1u));
    var out: VertexOutput;
    out.local = corner * shape.rectangle.zw + (corner * 2.0 - 1.0) * shape.softness;
    out.position = vec4<f32>(
        (out.local + shape.rectangle.xy) / shape.screen * 2.0 - 1.0,
        0.0,
        1.0,
    );
    return out;
}

// Returns how much of the pixel is covered by the rectangle, between 0.0 and 1.0.
fn coverage(local: vec2<f32>) -> f32 {
    let half_size = shape.rectangle.zw * 0.5;
    let centered = local - half_size;
    let radius = select(shape.radii.x, shape.radii.y, centered.y > 0.0);
    let corner = abs(centered) - half_size + radius;
    let distance = length(max(corner, vec2<f32>(0.0))) + min(max(corner.x, corner.y), 0.0) - radius;
    return 1.0 - smoothstep(-0.5 * shape.softness, 0.5 * shape.softness, distance);
}

@fragment
fn fragment_color(in: VertexOutput) -> @location(0) vec4<f32> {
    let color = mix(shape.top_color, shape.bottom_color, in.local.y / shape.rectangle.w);
    return vec4<f32>(color.rgb, color.a * coverage(in.local));
}

@fragment
fn fragment_content(in: VertexOutput) -> @location(0) vec4<f32> {
    // There is a single mip level.
    let color = textureSampleLevel(content, content_sampler, in.local / shape.rectangle.zw, 0.0);
    return vec4<f32>(color.rgb, coverage(in.local));
}

// Signed distance to an arrow whose tip is at the origin.
fn distance_to_arrow(point: vec2<f32>) -> f32 {
    var corners = array<vec2<f32>, 7>(
        vec2<f32>(0.0, 0.0),
        vec2<f32>(0.0, 17.0),
        vec2<f32>(3.9, 13.4),
        vec2<f32>(6.4, 19.2),
        vec2<f32>(9.0, 18.1),
        vec2<f32>(6.5, 12.4),
        vec2<f32>(12.0, 12.0),
    );
    var squared = dot(point - corners[0], point - corners[0]);
    var side = 1.0;
    var previous = corners[6];
    for (var i = 0u; i < 7u; i++) {
        let current = corners[i];
        let edge = previous - current;
        let relative = point - current;
        let nearest = relative - edge * clamp(dot(relative, edge) / dot(edge, edge), 0.0, 1.0);
        squared = min(squared, dot(nearest, nearest));
        let above = point.y >= current.y;
        let below = point.y < previous.y;
        let left = edge.x * relative.y > edge.y * relative.x;
        if (above && below && left) || (!above && !below && !left) {
            side = -side;
        }
        previous = current;
    }
    return side * sqrt(squared);
}

// White arrow with a black border. The rectangle starts at the tip of the arrow.
@fragment
fn fragment_pointer(in: VertexOutput) -> @location(0) vec4<f32> {
    let distance = distance_to_arrow(in.local);
    let white = 1.0 - smoothstep(-0.5, 0.5, distance);
    return vec4<f32>(vec3<f32>(white), 1.0 - smoothstep(1.0, 2.0, distance));
}
