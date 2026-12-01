"use client";

import { useEffect, useRef, useState } from "react";
import { createRenderer } from "./renderer";

const vertexShaderSource = [
  "#version 300 es",
  "void main() {",
  "  vec2 positions[3] = vec2[3](vec2(-1.0, -1.0), vec2(3.0, -1.0), vec2(-1.0, 3.0));",
  "  gl_Position = vec4(positions[gl_VertexID], 0.0, 1.0);",
  "}",
].join("\n");

const fragmentShaderSource = [
  "#version 300 es",
  "precision highp float;",
  "uniform vec2 u_resolution;",
  "uniform float u_time;",
  "out vec4 outColor;",
  "float hash21(vec2 p) {",
  "  p = fract(p * vec2(123.34, 456.21));",
  "  p += dot(p, p + 34.345);",
  "  return fract(p.x * p.y);",
  "}",
  "float noise21(vec2 p) {",
  "  vec2 i = floor(p);",
  "  vec2 f = fract(p);",
  "  f = f * f * (3.0 - 2.0 * f);",
  "  float a = hash21(i);",
  "  float b = hash21(i + vec2(1.0, 0.0));",
  "  float c = hash21(i + vec2(0.0, 1.0));",
  "  float d = hash21(i + vec2(1.0, 1.0));",
  "  return mix(mix(a, b, f.x), mix(c, d, f.x), f.y);",
  "}",
  "float fbm(vec2 p) {",
  "  float value = 0.0;",
  "  float amplitude = 0.5;",
  "  for (int i = 0; i < 4; i++) {",
  "    value += noise21(p) * amplitude;",
  "    p = p * 2.03 + vec2(17.1, 9.2);",
  "    amplitude *= 0.5;",
  "  }",
  "  return value;",
  "}",
  "void main() {",
  "  vec2 uv = gl_FragCoord.xy / u_resolution;",
  "  float shortSide = min(u_resolution.x, u_resolution.y);",
  "  float aspect = u_resolution.x / shortSide;",
  "  vec2 p = (gl_FragCoord.xy - 0.5 * u_resolution) / shortSide;",
  "  vec2 center = vec2(aspect * 0.22, 0.04);",
  "  vec2 q = p - center;",
  "  float radius = length(q);",
  "  float horizon = 0.145;",
  "  float outerX = aspect * 0.62;",
  "  float edge = 1.0 - smoothstep(outerX * 0.7, outerX, abs(q.x));",
  "  float flowNoise = fbm(vec2(q.x * 24.0 - u_time * 0.2, q.y * 68.0 + sin(q.x * 5.0 - u_time * 0.31) * 2.4));",
  "  float turbulence = fbm(vec2(q.x * 13.0 - u_time * 0.12, q.y * 22.0 + u_time * 0.025));",
  "  float warpedY = q.y + sin(q.x * 8.0 - u_time * 0.24) * 0.006 + (flowNoise - 0.5) * 0.025;",
  "  float diskCore = exp(-pow(warpedY / 0.025, 2.0)) * edge;",
  "  float diskGlow = exp(-pow(warpedY / 0.105, 2.0)) * edge;",
  "  float archHeight = horizon * 1.2 + 0.235 * sqrt(max(0.0, 1.0 - pow(q.x / outerX, 2.0)));",
  "  float arch = exp(-pow((abs(q.y) - archHeight) / 0.017, 2.0)) * edge;",
  "  float archHaze = exp(-pow((abs(q.y) - archHeight - 0.035) / 0.038, 2.0)) * edge;",
  "  float dust = fbm(uv * vec2(5.0, 12.0) + vec2(u_time * 0.003, 0.0));",
  "  vec3 color = vec3(0.006, 0.007, 0.009);",
  "  color += vec3(0.12, 0.035, 0.014) * exp(-pow(q.y / 0.42, 2.0)) * edge * dust * 0.28;",
  "  vec3 plasma = mix(vec3(0.66, 0.075, 0.012), vec3(1.0, 0.59, 0.24), smoothstep(0.22, 0.82, flowNoise));",
  "  color += plasma * (diskGlow * 0.5 + archHaze * 0.38);",
  "  color += mix(vec3(1.0, 0.17, 0.025), vec3(1.0, 0.82, 0.52), smoothstep(0.36, 0.83, turbulence)) * (diskCore * (0.5 + flowNoise) + arch * 0.9);",
  "  float starGrid = 1.0 - smoothstep(0.012, 0.042, length(fract(uv * vec2(132.0, 184.0)) - 0.5 - (vec2(hash21(floor(uv * vec2(132.0, 184.0)) + 3.1), hash21(floor(uv * vec2(132.0, 184.0)) + 7.7)) - 0.5)));",
  "  float starSeed = hash21(floor(uv * vec2(132.0, 184.0)));",
  "  float stars = starGrid * step(0.992, starSeed) * (0.62 + 0.38 * sin(u_time * 1.6 + starSeed * 70.0));",
  "  color += vec3(0.52, 0.66, 0.82) * stars * 0.78;",
  "  float rim = exp(-pow((radius - horizon * 1.055) / 0.012, 2.0));",
  "  color += vec3(1.0, 0.34, 0.095) * rim * 0.95;",
  "  float shadow = 1.0 - smoothstep(horizon * 0.985, horizon * 1.035, radius);",
  "  color = mix(color, vec3(0.001, 0.001, 0.002), shadow);",
  "  float foreground = exp(-pow((q.y - (flowNoise - 0.5) * 0.008) / 0.014, 2.0)) * edge;",
  "  vec3 frontColor = mix(vec3(1.0, 0.25, 0.045), vec3(1.0, 0.87, 0.62), exp(-abs(q.x) / 0.17));",
  "  color = mix(color, frontColor, foreground * 0.83);",
  "  color = color / (1.0 + color * 0.42);",
  "  outColor = vec4(color, 1.0);",
  "}",
].join("\n");

function compileShader(gl: WebGL2RenderingContext, type: number, source: string) {
  const shader = gl.createShader(type);
  if (!shader) return null;
  gl.shaderSource(shader, source);
  gl.compileShader(shader);
  if (!gl.getShaderParameter(shader, gl.COMPILE_STATUS)) {
    console.warn("Abyss WebGL shader failed:", gl.getShaderInfoLog(shader));
    gl.deleteShader(shader);
    return null;
  }
  return shader;
}

function startWebGL(
  canvas: HTMLCanvasElement,
  onReady: () => void,
  onFailure: () => void
) {
  const gl = canvas.getContext("webgl2", {
    alpha: false,
    antialias: false,
    powerPreference: "low-power",
  });
  if (!gl) return null;

  const vertexShader = compileShader(gl, gl.VERTEX_SHADER, vertexShaderSource);
  const fragmentShader = compileShader(gl, gl.FRAGMENT_SHADER, fragmentShaderSource);
  if (!vertexShader || !fragmentShader) {
    if (vertexShader) gl.deleteShader(vertexShader);
    if (fragmentShader) gl.deleteShader(fragmentShader);
    return null;
  }

  const program = gl.createProgram();
  if (!program) return null;
  gl.attachShader(program, vertexShader);
  gl.attachShader(program, fragmentShader);
  gl.linkProgram(program);
  gl.deleteShader(vertexShader);
  gl.deleteShader(fragmentShader);
  if (!gl.getProgramParameter(program, gl.LINK_STATUS)) {
    console.warn("Abyss WebGL program failed:", gl.getProgramInfoLog(program));
    gl.deleteProgram(program);
    return null;
  }

  const vertexArray = gl.createVertexArray();
  if (!vertexArray) {
    gl.deleteProgram(program);
    return null;
  }
  gl.bindVertexArray(vertexArray);
  gl.useProgram(program);

  const resolutionLocation = gl.getUniformLocation(program, "u_resolution");
  const timeLocation = gl.getUniformLocation(program, "u_time");
  const reducedMotion = window.matchMedia("(prefers-reduced-motion: reduce)");
  let animationFrame = 0;
  let lastFrame = 0;
  let disposed = false;

  const resize = () => {
    const bounds = canvas.getBoundingClientRect();
    const cssWidth = Math.max(1, bounds.width || window.innerWidth);
    const cssHeight = Math.max(1, bounds.height || window.innerHeight);
    const maxDimensionScale = 1500 / Math.max(cssWidth, cssHeight);
    const pixelRatio = Math.min(window.devicePixelRatio || 1, 1.25, maxDimensionScale);
    canvas.width = Math.max(1, Math.round(cssWidth * pixelRatio));
    canvas.height = Math.max(1, Math.round(cssHeight * pixelRatio));
    gl.viewport(0, 0, canvas.width, canvas.height);
    gl.uniform2f(resolutionLocation, canvas.width, canvas.height);
    draw(reducedMotion.matches ? 0 : performance.now());
  };

  const draw = (now: number) => {
    if (disposed) return;
    gl.uniform1f(timeLocation, now * 0.001);
    gl.drawArrays(gl.TRIANGLES, 0, 3);
  };

  const stop = () => {
    if (animationFrame) cancelAnimationFrame(animationFrame);
    animationFrame = 0;
  };

  const frame = (now: number) => {
    animationFrame = 0;
    if (disposed || document.hidden || reducedMotion.matches) return;
    if (now - lastFrame >= 1000 / 30) {
      lastFrame = now;
      draw(now);
    }
    animationFrame = requestAnimationFrame(frame);
  };

  const start = () => {
    if (!disposed && !document.hidden && !reducedMotion.matches && !animationFrame) {
      animationFrame = requestAnimationFrame(frame);
    }
  };

  const onVisibilityChange = () => document.hidden ? stop() : start();
  const onMotionChange = () => {
    if (reducedMotion.matches) {
      stop();
      draw(0);
    } else {
      start();
    }
  };
  const onContextLost = (event: Event) => {
    event.preventDefault();
    stop();
    onFailure();
  };
  const resizeObserver = typeof ResizeObserver === "undefined" ? null : new ResizeObserver(resize);

  resizeObserver?.observe(canvas);
  if (!resizeObserver) window.addEventListener("resize", resize, { passive: true });
  document.addEventListener("visibilitychange", onVisibilityChange);
  reducedMotion.addEventListener("change", onMotionChange);
  canvas.addEventListener("webglcontextlost", onContextLost);
  resize();
  onReady();
  start();

  return () => {
    disposed = true;
    stop();
    resizeObserver?.disconnect();
    if (!resizeObserver) window.removeEventListener("resize", resize);
    document.removeEventListener("visibilitychange", onVisibilityChange);
    reducedMotion.removeEventListener("change", onMotionChange);
    canvas.removeEventListener("webglcontextlost", onContextLost);
    gl.deleteVertexArray(vertexArray);
    gl.deleteProgram(program);
  };
}

/** Keeps the original high-detail renderer on desktop and uses WebGL2 on touch devices. */
export function AbyssCore() {
  const webGpuCanvasRef = useRef<HTMLCanvasElement>(null);
  const webGlCanvasRef = useRef<HTMLCanvasElement>(null);
  const [renderer, setRenderer] = useState<"loading" | "webgpu" | "webgl" | "fallback">("loading");

  useEffect(() => {
    let disposed = false;
    let gpuRenderer: ReturnType<typeof createRenderer> | undefined;
    let stopWebGL: (() => void) | undefined;
    let fallbackStarted = false;
    let gpuTimeout = 0;

    const hostWindow = window as Window & { __abyssCoreStatus?: string };
    const settle = (status: "ready" | "unsupported" | "unavailable") => {
      hostWindow.__abyssCoreStatus = status;
      window.dispatchEvent(new Event("abyss-core-settled"));
    };

    const useWebGL = () => {
      if (disposed || fallbackStarted) return;
      fallbackStarted = true;
      window.clearTimeout(gpuTimeout);
      gpuRenderer?.dispose();
      const canvas = webGlCanvasRef.current;
      if (!canvas) {
        setRenderer("fallback");
        settle("unavailable");
        return;
      }
      const cleanup = startWebGL(
        canvas,
        () => {
          if (!disposed) {
            setRenderer("webgl");
            settle("ready");
          }
        },
        () => {
          if (!disposed) {
            setRenderer("fallback");
            settle("unavailable");
          }
        }
      );
      if (cleanup) {
        stopWebGL = cleanup;
      } else {
        setRenderer("fallback");
        settle("unsupported");
      }
    };

    const phoneLayout = window.matchMedia("(max-width: 900px), (pointer: coarse)").matches;
    const gpuCanvas = webGpuCanvasRef.current;
    if (phoneLayout || !navigator.gpu || !gpuCanvas) {
      useWebGL();
    } else {
      gpuRenderer = createRenderer({ canvas: gpuCanvas });
      gpuTimeout = window.setTimeout(useWebGL, 8000);
      void gpuRenderer.ready.then(() => {
        if (disposed || fallbackStarted) return;
        window.clearTimeout(gpuTimeout);
        setRenderer("webgpu");
        settle("ready");
      }).catch(() => {
        useWebGL();
      });
    }

    return () => {
      disposed = true;
      window.clearTimeout(gpuTimeout);
      gpuRenderer?.dispose();
      stopWebGL?.();
    };
  }, []);

  return (
    <div className="abyss-core" aria-hidden="true">
      <canvas
        ref={webGpuCanvasRef}
        className={renderer === "webgpu" ? "abyss-canvas abyss-canvas-ready" : "abyss-canvas"}
      />
      <canvas
        ref={webGlCanvasRef}
        className={renderer === "webgl" ? "abyss-canvas abyss-canvas-ready" : "abyss-canvas"}
      />
      {(renderer === "loading" || renderer === "fallback") && (
        <div className="abyss-fallback" />
      )}
    </div>
  );
}

export default AbyssCore;
