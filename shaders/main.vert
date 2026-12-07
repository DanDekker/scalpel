#version 450
/* SDL_GPU SPIR-V: uniforms in set 2, sampled textures in set 0. */
layout(location = 0) in vec2 pos;
layout(location = 1) in vec4 col;
layout(location = 2) in vec2 uv;
layout(set = 2, binding = 0) uniform U { vec2 viewport; } u;
layout(location = 0) out vec4 v_col;
layout(location = 1) out vec2 v_uv;
layout(location = 2) out vec2 v_screen;
void main() {
    vec2 ndc = vec2(pos.x / u.viewport.x * 2.0 - 1.0, 1.0 - pos.y / u.viewport.y * 2.0);
    gl_Position = vec4(ndc, 0.0, 1.0);
    v_col = col;
    v_uv = uv;
    v_screen = vec2(ndc.x * 0.5 + 0.5, 0.5 - ndc.y * 0.5);
}
