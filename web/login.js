(() => {
  "use strict";

  const root = document.documentElement;
  const themeToggle = document.querySelector("#theme-toggle");
  const form = document.querySelector("#login-form");
  const username = document.querySelector("#username");
  const password = document.querySelector("#password");
  const reveal = document.querySelector("#reveal");
  const submit = document.querySelector("#submit");
  const submitLabel = document.querySelector(".submit__label");
  const error = document.querySelector("#error");

  const syncThemeLabel = () => {
    const next = root.dataset.theme === "dark" ? "light" : "dark";
    themeToggle.setAttribute("aria-label", `Switch to ${next} theme`);
    document.querySelector('meta[name="theme-color"]').setAttribute("content", root.dataset.theme === "dark" ? "#080b12" : "#dbe7f1");
  };

  themeToggle.addEventListener("click", () => {
    root.dataset.theme = root.dataset.theme === "dark" ? "light" : "dark";
    try {
      localStorage.setItem("aegio-theme", root.dataset.theme);
    } catch (_) {
      // Theme still works when storage is unavailable.
    }
    syncThemeLabel();
    window.dispatchEvent(new CustomEvent("aegio:theme"));
  });

  syncThemeLabel();

  reveal.addEventListener("click", () => {
    const visible = password.type === "password";
    password.type = visible ? "text" : "password";
    reveal.classList.toggle("is-visible", visible);
    reveal.setAttribute("aria-label", visible ? "Hide password" : "Show password");
    reveal.setAttribute("title", visible ? "Hide password" : "Show password");
    password.focus({ preventScroll: true });
  });

  const showError = (message) => {
    error.textContent = message;
    error.hidden = false;
  };

  const clearError = () => {
    error.hidden = true;
    error.textContent = "";
  };

  [username, password].forEach((input) => input.addEventListener("input", clearError));

  form.addEventListener("submit", async (event) => {
    event.preventDefault();
    clearError();
    submit.disabled = true;
    submit.classList.add("is-loading");
    submitLabel.textContent = "Signing in";

    try {
      const response = await fetch("/aegio/login", {
        method: "POST",
        credentials: "same-origin",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ username: username.value, password: password.value }),
      });

      if (response.ok) {
        window.location.replace("/");
        return;
      }

      if (response.status === 429) {
        showError("Too many attempts. Try again later.");
      } else if (response.status === 503) {
        showError("Login is not configured.");
      } else if (response.status === 403) {
        showError("This request could not be verified. Check your proxy or allowed origins.");
      } else if (response.status === 401) {
        showError("Invalid username or password.");
      } else {
        showError("Unable to sign in. Try again.");
      }
      password.select();
    } catch (_) {
      showError("Unable to connect. Try again.");
    } finally {
      submit.disabled = false;
      submit.classList.remove("is-loading");
      submitLabel.textContent = "Sign in";
    }
  });

  fetch("/aegio/session", { credentials: "same-origin", cache: "no-store" })
    .then((response) => response.ok ? response.json() : null)
    .then((session) => {
      if (session && session.authenticated) window.location.replace("/");
    })
    .catch(() => {});

  const canvas = document.querySelector("#liquid");
  const gl = canvas.getContext("webgl", { alpha: false, antialias: false, powerPreference: "low-power" });
  if (!gl) {
    document.body.classList.add("no-webgl");
    return;
  }

  const vertexSource = `
    attribute vec2 a_position;
    void main() {
      gl_Position = vec4(a_position, 0.0, 1.0);
    }
  `;

  const fragmentSource = `
    precision highp float;
    uniform vec2 u_resolution;
    uniform float u_time;
    uniform float u_theme;

    mat2 rotate(float a) {
      float c = cos(a), s = sin(a);
      return mat2(c, -s, s, c);
    }

    float hash(vec2 p) {
      return fract(sin(dot(p, vec2(127.1, 311.7))) * 43758.5453123);
    }

    float noise(vec2 p) {
      vec2 i = floor(p), f = fract(p);
      f = f * f * (3.0 - 2.0 * f);
      return mix(mix(hash(i), hash(i + vec2(1.0, 0.0)), f.x),
                 mix(hash(i + vec2(0.0, 1.0)), hash(i + vec2(1.0, 1.0)), f.x), f.y);
    }

    float liquid(vec2 p, float t) {
      float f = 0.0;
      vec2 c1 = vec2(sin(t * 0.19) * 0.22 - 0.55, cos(t * 0.16) * 0.18 + 0.18);
      vec2 c2 = vec2(cos(t * 0.14) * 0.25 + 0.62, sin(t * 0.21) * 0.2 - 0.28);
      vec2 c3 = vec2(sin(t * 0.11 + 2.0) * 0.35 + 0.12, cos(t * 0.17 + 1.0) * 0.3 - 0.62);
      vec2 c4 = vec2(cos(t * 0.12 + 1.4) * 0.28 - 0.05, sin(t * 0.15 + 2.3) * 0.32 + 0.7);
      vec2 q1 = rotate(-0.55 + sin(t * 0.1) * 0.2) * (p - c1);
      vec2 q2 = rotate(0.7 + cos(t * 0.13) * 0.25) * (p - c2);
      vec2 q3 = rotate(-0.2) * (p - c3);
      vec2 q4 = rotate(0.35) * (p - c4);
      f += exp(-dot(q1 * vec2(0.9, 1.25), q1 * vec2(0.9, 1.25)) * 2.2);
      f += exp(-dot(q2 * vec2(1.2, 0.85), q2 * vec2(1.2, 0.85)) * 2.5);
      f += exp(-dot(q3 * vec2(1.05, 1.05), q3 * vec2(1.05, 1.05)) * 3.1);
      f += exp(-dot(q4 * vec2(0.92, 1.2), q4 * vec2(0.92, 1.2)) * 2.7);
      return f;
    }

    void main() {
      vec2 p = (gl_FragCoord.xy * 2.0 - u_resolution) / min(u_resolution.x, u_resolution.y);
      float t = u_time;
      float aspect = u_resolution.x / u_resolution.y;
      vec3 darkTop = vec3(0.018, 0.027, 0.052);
      vec3 darkBottom = vec3(0.035, 0.047, 0.078);
      vec3 lightTop = vec3(0.84, 0.9, 0.95);
      vec3 lightBottom = vec3(0.68, 0.79, 0.88);
      vec3 top = mix(darkTop, lightTop, u_theme);
      vec3 bottom = mix(darkBottom, lightBottom, u_theme);
      vec3 color = mix(bottom, top, smoothstep(-1.2, 1.2, p.y));

      float haze = exp(-length(p - vec2(-0.7, 0.45)) * 1.5);
      color += mix(vec3(0.015, 0.07, 0.095), vec3(0.09, 0.1, 0.04), u_theme) * haze;
      color += mix(vec3(0.045, 0.015, 0.075), vec3(0.07, 0.045, 0.08), u_theme) * exp(-length(p - vec2(0.8, -0.55)) * 1.7);

      float h = liquid(p, t);
      float e = 0.012;
      float hx = liquid(p + vec2(e, 0.0), t);
      float hy = liquid(p + vec2(0.0, e), t);
      vec3 normal = normalize(vec3((h - hx) * 2.4, (h - hy) * 2.4, 0.24));
      vec3 lightDir = normalize(vec3(-0.45, 0.7, 0.85));
      float diffuse = max(dot(normal, lightDir), 0.0);
      float spec = pow(max(dot(reflect(-lightDir, normal), vec3(0.0, 0.0, 1.0)), 0.0), 46.0);
      float fresnel = pow(1.0 - max(normal.z, 0.0), 2.1);
      float body = smoothstep(0.12, 1.15, h);
      float rim = smoothstep(0.52, 1.2, h) - smoothstep(0.95, 1.7, h);

      vec3 cyan = mix(vec3(0.12, 0.63, 0.82), vec3(0.15, 0.58, 0.72), u_theme);
      vec3 violet = mix(vec3(0.38, 0.24, 0.68), vec3(0.45, 0.38, 0.7), u_theme);
      vec3 pearl = mix(vec3(0.68, 0.88, 0.96), vec3(0.96, 0.98, 1.0), u_theme);
      vec3 tint = mix(cyan, violet, smoothstep(-0.7, 0.8, p.x + p.y * 0.35));
      tint = mix(tint, pearl, fresnel * 0.65);

      color = mix(color, color * 0.76 + tint * 0.32, body * 0.5);
      color += tint * rim * mix(0.18, 0.11, u_theme);
      color += pearl * spec * 0.85;
      color += tint * fresnel * 0.18;
      color += tint * diffuse * body * 0.035;

      float vignette = 1.0 - smoothstep(0.35, 1.8, length(p * vec2(0.72, 0.9)));
      color *= mix(0.7, 1.0, vignette);
      color += (hash(gl_FragCoord.xy + fract(t) * 100.0) - 0.5) * 0.012;
      gl_FragColor = vec4(color, 1.0);
    }
  `;

  const compile = (type, source) => {
    const shader = gl.createShader(type);
    gl.shaderSource(shader, source);
    gl.compileShader(shader);
    if (!gl.getShaderParameter(shader, gl.COMPILE_STATUS)) {
      const message = gl.getShaderInfoLog(shader);
      gl.deleteShader(shader);
      throw new Error(message || "Shader compilation failed");
    }
    return shader;
  };

  let program;
  try {
    const vertex = compile(gl.VERTEX_SHADER, vertexSource);
    const fragment = compile(gl.FRAGMENT_SHADER, fragmentSource);
    program = gl.createProgram();
    gl.attachShader(program, vertex);
    gl.attachShader(program, fragment);
    gl.linkProgram(program);
    gl.deleteShader(vertex);
    gl.deleteShader(fragment);
    if (!gl.getProgramParameter(program, gl.LINK_STATUS)) throw new Error("Program link failed");
  } catch (_) {
    document.body.classList.add("no-webgl");
    return;
  }

  gl.useProgram(program);
  const buffer = gl.createBuffer();
  gl.bindBuffer(gl.ARRAY_BUFFER, buffer);
  gl.bufferData(gl.ARRAY_BUFFER, new Float32Array([-1, -1, 1, -1, -1, 1, -1, 1, 1, -1, 1, 1]), gl.STATIC_DRAW);
  const position = gl.getAttribLocation(program, "a_position");
  gl.enableVertexAttribArray(position);
  gl.vertexAttribPointer(position, 2, gl.FLOAT, false, 0, 0);
  const resolution = gl.getUniformLocation(program, "u_resolution");
  const time = gl.getUniformLocation(program, "u_time");
  const theme = gl.getUniformLocation(program, "u_theme");
  const reducedMotion = window.matchMedia("(prefers-reduced-motion: reduce)");
  let frame = 0;
  let themeValue = root.dataset.theme === "light" ? 1 : 0;
  let currentTheme = themeValue;

  const resize = () => {
    const dpr = Math.min(window.devicePixelRatio || 1, 2);
    canvas.width = Math.round(window.innerWidth * dpr);
    canvas.height = Math.round(window.innerHeight * dpr);
    gl.viewport(0, 0, canvas.width, canvas.height);
    gl.uniform2f(resolution, canvas.width, canvas.height);
  };

  const draw = (milliseconds) => {
    currentTheme += (themeValue - currentTheme) * 0.07;
    gl.uniform1f(time, reducedMotion.matches ? 8.0 : milliseconds * 0.001);
    gl.uniform1f(theme, currentTheme);
    gl.drawArrays(gl.TRIANGLES, 0, 6);
    if (!reducedMotion.matches && !document.hidden) frame = requestAnimationFrame(draw);
  };

  const render = () => {
    cancelAnimationFrame(frame);
    resize();
    // Use the real clock, not a fixed 8000ms: requestAnimationFrame
    // passes performance.now(), so a fixed seed made the animation
    // jump backwards on the first frame and on every render().
    // Reduced motion still pins the shader time to 8.0 inside draw().
    draw(performance.now());
  };

  window.addEventListener("resize", render, { passive: true });
  window.addEventListener("aegio:theme", () => {
    themeValue = root.dataset.theme === "light" ? 1 : 0;
    render();
  });
  document.addEventListener("visibilitychange", () => {
    if (!document.hidden && !reducedMotion.matches) render();
  });
  reducedMotion.addEventListener?.("change", render);
  resize();
  draw(performance.now());
  canvas.classList.add("is-ready");
})();
