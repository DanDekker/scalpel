#version 450
layout(set = 0, binding = 0) uniform sampler2D tex;
layout(set = 2, binding = 0) uniform U { vec2 texel; } u;
layout(location = 0) in vec2 v_uv;
layout(location = 0) out vec4 out_color;
void main() {
    vec4 c = texture(tex, v_uv) * 0.227027;
    c += texture(tex, v_uv + vec2(u.texel.x, 0.0)) * 0.1945946;
    c += texture(tex, v_uv - vec2(u.texel.x, 0.0)) * 0.1945946;
    c += texture(tex, v_uv + vec2(0.0, u.texel.y)) * 0.1945946;
    c += texture(tex, v_uv - vec2(0.0, u.texel.y)) * 0.1945946;
    out_color = c;
}
