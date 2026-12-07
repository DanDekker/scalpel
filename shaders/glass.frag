#version 450
/* Liquid glass: sample the blurred backdrop in screen space, tint. */
layout(set = 0, binding = 0) uniform sampler2D backdrop;
layout(location = 0) in vec4 v_col;
layout(location = 1) in vec2 v_uv;
layout(location = 2) in vec2 v_screen;
layout(location = 0) out vec4 out_color;
void main() {
    vec4 bg = texture(backdrop, v_screen);
    out_color = vec4(mix(bg.rgb, v_col.rgb, v_col.a), 1.0);
}
