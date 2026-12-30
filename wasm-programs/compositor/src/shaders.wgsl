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
    // Only for the characters. Position in `glyphs` of the first pixel, and number of pixels per row.
    glyph: vec2<u32>,
    // Distance in pixels over which the borders of the rectangle fade out. 1.0 for sharp borders.
    softness: f32,
}

var<immediate> shape: Shape;

@group(0) @binding(0) var content: texture_2d<f32>;
@group(0) @binding(1) var content_sampler: sampler;
// Characters. Each pixel is one byte that indicates how much of it is covered.
@group(0) @binding(2) var<storage, read> glyphs: array<u32>;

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

// Character. The rectangle must be aligned with the pixels of the screen, have the same size as the
// character, and have a softness of 0.0.
@fragment
fn fragment_glyph(in: VertexOutput) -> @location(0) vec4<f32> {
    let pixel = vec2<u32>(in.local);
    let index = shape.glyph.x + pixel.y * shape.glyph.y + pixel.x;
    let covered = f32((glyphs[index / 4u] >> (8u * (index % 4u))) & 0xffu) / 255.0;
    return vec4<f32>(shape.top_color.rgb, shape.top_color.a * covered);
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

// Distance to the segment between two points.
fn distance_to_line(point: vec2<f32>, start: vec2<f32>, end: vec2<f32>) -> f32 {
    let line = end - start;
    let relative = point - start;
    return length(relative - line * clamp(dot(relative, line) / dot(line, line), 0.0, 1.0));
}

// Distance to an arc of circle. `middle` is the direction from the center of the circle to the
// middle of the arc, and `half_angle` is half of the angle that the arc covers, in radians.
fn distance_to_arc(
    point: vec2<f32>,
    center: vec2<f32>,
    radius: f32,
    middle: vec2<f32>,
    half_angle: f32,
) -> f32 {
    let direction = normalize(middle);
    let relative = point - center;
    // The arc is symmetric. In this coordinate system, its middle is on the Y axis.
    let mirrored = vec2<f32>(
        abs(relative.x * direction.y - relative.y * direction.x),
        dot(relative, direction),
    );
    let end = vec2<f32>(sin(half_angle), cos(half_angle));
    if mirrored.x * end.y > mirrored.y * end.x {
        return distance(mirrored, end * radius);
    }
    return abs(length(mirrored) - radius);
}

// Distance to the lines that form the letter "r". The origin is the top left corner of the letter,
// without its thickness.
fn distance_to_r(point: vec2<f32>) -> f32 {
    return min(
        distance_to_line(point, vec2<f32>(0.0, 0.0), vec2<f32>(0.0, 4.0)),
        distance_to_arc(point, vec2<f32>(1.6, 1.6), 1.6, vec2<f32>(-0.5, -1.0), 1.15),
    );
}

// Text "redshirt". The rectangle must be 33 units wide and 8 units high, where a unit is a quarter
// of the height of the letter "e".
@fragment
fn fragment_logo(in: VertexOutput) -> @location(0) vec4<f32> {
    let unit = shape.rectangle.w / 8.0;
    // The margin leaves space for the thickness of the lines.
    let point = in.local / unit - 0.5;

    // r
    var distance = distance_to_r(point - vec2<f32>(0.0, 3.0));
    // e
    distance = min(distance, distance_to_line(point, vec2<f32>(3.6, 5.0), vec2<f32>(7.6, 5.0)));
    distance = min(
        distance,
        distance_to_arc(point, vec2<f32>(5.6, 5.0), 2.0, vec2<f32>(-0.906, -0.423), 2.705),
    );
    // d
    distance = min(distance, abs(length(point - vec2<f32>(11.0, 5.0)) - 2.0));
    distance = min(distance, distance_to_line(point, vec2<f32>(13.0, 0.0), vec2<f32>(13.0, 7.0)));
    // s
    distance = min(distance, distance_to_line(point, vec2<f32>(15.7, 3.0), vec2<f32>(17.0, 3.0)));
    distance = min(
        distance,
        distance_to_arc(point, vec2<f32>(15.7, 4.0), 1.0, vec2<f32>(-1.0, 0.0), 1.5708),
    );
    distance = min(distance, distance_to_line(point, vec2<f32>(15.7, 5.0), vec2<f32>(16.3, 5.0)));
    distance = min(
        distance,
        distance_to_arc(point, vec2<f32>(16.3, 6.0), 1.0, vec2<f32>(1.0, 0.0), 1.5708),
    );
    distance = min(distance, distance_to_line(point, vec2<f32>(14.8, 7.0), vec2<f32>(16.3, 7.0)));
    // h
    distance = min(distance, distance_to_line(point, vec2<f32>(19.2, 0.0), vec2<f32>(19.2, 7.0)));
    distance = min(
        distance,
        distance_to_arc(point, vec2<f32>(20.9, 4.7), 1.7, vec2<f32>(0.0, -1.0), 1.5708),
    );
    distance = min(distance, distance_to_line(point, vec2<f32>(22.6, 4.7), vec2<f32>(22.6, 7.0)));
    // i
    distance = min(distance, distance_to_line(point, vec2<f32>(24.4, 3.0), vec2<f32>(24.4, 7.0)));
    // The dot is slightly larger than the lines.
    distance = min(distance, length(point - vec2<f32>(24.4, 1.2)) - 0.1);
    // r
    distance = min(distance, distance_to_r(point - vec2<f32>(26.2, 3.0)));
    // t
    distance = min(distance, distance_to_line(point, vec2<f32>(30.8, 1.2), vec2<f32>(30.8, 5.8)));
    distance = min(
        distance,
        distance_to_arc(point, vec2<f32>(32.0, 5.8), 1.2, vec2<f32>(-1.0, 1.0), 0.7854),
    );
    distance = min(distance, distance_to_line(point, vec2<f32>(29.8, 3.0), vec2<f32>(32.0, 3.0)));

    let covered = 1.0 - smoothstep(-0.5, 0.5, (distance - 0.35) * unit);
    return vec4<f32>(shape.top_color.rgb, shape.top_color.a * covered);
}
