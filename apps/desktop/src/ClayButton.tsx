// SPDX-FileCopyrightText: 2026 Open Secret Manager contributors
// SPDX-License-Identifier: GPL-3.0-only
// Tactile kiln-fired terracotta / earthenware WebGL2 surface button for the
// locked/create-vault hero CTA, visually paired with <ClayKeySculpture />.
// Uses the same linear-space Oren-Nayar rough clay shading and 0% GPU idle
// sleep, with a clean solid-accent fallback when WebGL2 is unavailable.
import { useEffect, useRef, useState, type ButtonHTMLAttributes, type PointerEvent as ReactPointerEvent, type ReactNode } from "react";
import type { ResolvedTheme } from "./theme";

const VERTEX_SHADER = `#version 300 es
in vec2 aPos;
void main() {
  gl_Position = vec4(aPos, 0.0, 1.0);
}`;

const FRAGMENT_SHADER = `#version 300 es
precision highp float;

out vec4 fragColor;

uniform vec2  uRes;
uniform float uRadiusPx;
uniform float uDark;
uniform vec2  uPointer;  // -1..1 across button
uniform float uHover;    // 0..1
uniform float uPress;    // 0..1

float hash21(vec2 p) {
  p = fract(p * vec2(123.34, 456.21));
  p += dot(p, p + 45.32);
  return fract(p.x * p.y);
}

float noise2(vec2 p) {
  vec2 i = floor(p);
  vec2 f = fract(p);
  vec2 u = f * f * (3.0 - 2.0 * f);
  return mix(
    mix(hash21(i + vec2(0.0, 0.0)), hash21(i + vec2(1.0, 0.0)), u.x),
    mix(hash21(i + vec2(0.0, 1.0)), hash21(i + vec2(1.0, 1.0)), u.x),
    u.y
  );
}

// Fine kiln-fired stoneware micro-relief matching ClayKeySculpture's powdery grain
float clayGrain(vec2 p) {
  float n1   = noise2(p * 26.0 + 1.7);
  float n2   = noise2(p * 68.0 + 9.2);
  float n3   = noise2(p * 148.0 + 3.4);
  float pore = smoothstep(0.84, 0.96, noise2(p * 104.0 + 14.6));
  return n1 * 0.25 + n2 * 0.37 + n3 * 0.38 - pore * 0.48;
}

// Signed distance to rounded button silhouette in height-normalized coordinates
// (y in [-1, 1], x in [-aspect, aspect]). Negative inside.
float sdRoundedRect(vec2 p, vec2 halfExt, float r) {
  vec2 q = abs(p) - (halfExt - r);
  return length(max(q, 0.0)) + min(max(q.x, q.y), 0.0) - r;
}

// Total 3D ceramic height of the hand-pressed terracotta tablet (subtle rounded
// outer lip + delicate ceramic dish shoulder matching the clay tray above)
float surfaceHeight(vec2 p, vec2 halfExt, float r, out float edgeDist, out float grainVal) {
  float rimWobble = (noise2(p * 6.0 + 7.1) - 0.5) * 0.008;
  float d = sdRoundedRect(p, halfExt, r) + rimWobble;
  edgeDist = max(-d, 0.0);

  // Softly rounded hand-smoothed outer clay shoulder (no sharp plastic edge)
  float outerW = 0.17;
  float t = clamp(edgeDist / outerW, 0.0, 1.0);
  float inv = 1.0 - t;
  float outerShoulder = sqrt(max(1.0 - inv * inv, 0.0)) * 0.135;

  // Delicate ceramic lip transition into a gently recessed clay bed (mirrors the tray)
  float dishStep = smoothstep(0.15, 0.33, edgeDist) * -0.036;

  // Barely-perceptible organic hand-thrown undulation across the clay bed
  float warp = (noise2(p * 2.2 + 4.3) - 0.5) * 0.010;

  // Fine powdery earthenware grain perturbed into the surface normal
  grainVal = clayGrain(p);
  float micro = (grainVal - 0.46) * 0.016;

  return outerShoulder + dishStep + warp + micro;
}

// Oren-Nayar matte mineral diffuse BRDF (matches ClayKeySculpture)
float orenNayar(vec3 L, vec3 V, vec3 N, float rough) {
  float r2 = rough * rough;
  float A = 1.0 - 0.5 * (r2 / (r2 + 0.33));
  float B = 0.45 * (r2 / (r2 + 0.09));
  float NdotL = clamp(dot(N, L), 0.0, 1.0);
  float NdotV = clamp(dot(N, V), 0.0, 1.0);
  float sinTheta = sqrt(max(0.0, 1.0 - NdotL * NdotL)) * sqrt(max(0.0, 1.0 - NdotV * NdotV));
  float tanBeta = sinTheta / max(max(NdotL, NdotV), 0.001);
  vec3 Lp = normalize(L - N * NdotL + 1e-4);
  vec3 Vp = normalize(V - N * NdotV + 1e-4);
  float cosPhi = max(0.0, dot(Lp, Vp));
  return NdotL * (A + B * cosPhi * tanBeta);
}

float ggxSpec(vec3 N, vec3 V, vec3 L, float rough) {
  vec3 H = normalize(V + L);
  float NdotH = max(dot(N, H), 0.0);
  float NdotV = max(dot(N, V), 0.001);
  float NdotL = max(dot(N, L), 0.001);
  float a = rough * rough;
  float a2 = a * a;
  float d = NdotH * NdotH * (a2 - 1.0) + 1.0;
  float D = a2 / (3.14159265 * d * d + 1e-5);
  float k = (rough + 1.0) * (rough + 1.0) * 0.125;
  float G = (NdotV / (NdotV * (1.0 - k) + k)) * (NdotL / (NdotL * (1.0 - k) + k));
  return (D * G) / (4.0 * NdotV * NdotL + 1e-4);
}

vec3 acesToneMap(vec3 x) {
  return clamp((x * (2.51 * x + 0.03)) / (x * (2.43 * x + 0.59) + 0.14), 0.0, 1.0);
}

void main() {
  float aspect = uRes.x / max(uRes.y, 1.0);
  vec2 uv = gl_FragCoord.xy / max(uRes, vec2(1.0));
  vec2 p = (uv - 0.5) * vec2(aspect, 1.0) * 2.0;
  vec2 halfExt = vec2(aspect, 1.0);
  float cornerR = clamp((uRadiusPx * 2.0) / max(uRes.y, 1.0), 0.05, 0.96);

  float edgeDist = 0.0;
  float grainVal = 0.0;
  surfaceHeight(p, halfExt, cornerR, edgeDist, grainVal);

  // Finite-difference 3D surface normal from sculpted lip + powdery micro-grain
  float eps = 0.0075;
  float eTmp, gTmp;
  float hR = surfaceHeight(p + vec2(eps, 0.0), halfExt, cornerR, eTmp, gTmp);
  float hL = surfaceHeight(p - vec2(eps, 0.0), halfExt, cornerR, eTmp, gTmp);
  float hU = surfaceHeight(p + vec2(0.0, eps), halfExt, cornerR, eTmp, gTmp);
  float hD = surfaceHeight(p - vec2(0.0, eps), halfExt, cornerR, eTmp, gTmp);
  vec3 N = normalize(vec3((hL - hR) / (2.0 * eps), (hD - hU) / (2.0 * eps), 1.0));
  vec3 V = normalize(vec3(-p.x * 0.05, -p.y * 0.05, 1.0));

  // Matched upper-left studio softbox + subtle opposing fill (identical rig to ClayKeySculpture)
  vec3 L = normalize(vec3(
    -0.42 + uPointer.x * (0.45 * uHover),
     0.62 - uPointer.y * (0.36 * uHover),
     1.22 - uPress * 0.18
  ));
  vec3 Lfill = normalize(vec3(0.65, -0.35, 0.95));

  // Same powdery terracotta hue family as ClayKeySculpture (G/R ~0.50, B/R ~0.32),
  // calibrated rich enough in Light mode so porcelain-white lettering stays crisp (>5.5:1).
  vec3 claySrgb = mix(vec3(0.64, 0.315, 0.198), vec3(0.72, 0.372, 0.244), uDark);
  vec3 clayBase = pow(claySrgb, vec3(2.2));

  // Subtle kiln firing variation + ultra-fine mineral grog specs (matched to tray above)
  float kiln     = noise2(p * 3.0 + 11.4);
  float grogDark = smoothstep(0.84, 0.96, noise2(p * 132.0 + 7.1));
  float grogLite = smoothstep(0.88, 0.97, noise2(p * 164.0 + 41.7));
  vec3 albedo = clayBase * mix(0.94, 1.06, kiln);
  albedo = mix(albedo, albedo * 0.56, grogDark * 0.42);
  albedo = mix(albedo, albedo * 1.32 + vec3(0.02), grogLite * 0.24);

  // Subtle ambient occlusion strictly in the inner lip crease and outer rim base
  float creaseAO = 1.0 - 0.14 * exp(-pow((edgeDist - 0.25) / 0.065, 2.0));
  float rimAO    = mix(0.89, 1.0, smoothstep(0.0, 0.09, edgeDist));
  float ao       = creaseAO * rimAO;

  float hoverLift = 1.0 + 0.08 * uHover - 0.10 * uPress;

  // Powdery matte Oren-Nayar clay shading + soft mineral grazing sheen
  float diffKey  = orenNayar(L, V, N, 0.92);
  float diffFill = orenNayar(Lfill, V, N, 0.86) * 0.30;
  float sheen    = ggxSpec(N, V, L, 0.65) * 0.10;
  float fres     = pow(1.0 - max(dot(N, V), 0.0), 3.0) * 0.15;

  vec3 col = albedo * (0.36 * ao + diffKey * 1.02 * hoverLift + diffFill * ao);
  col += vec3(1.0, 0.92, 0.85) * sheen * hoverLift;
  col += albedo * fres * (0.50 + 0.50 * ao);

  // Gentle warm studio lamp bloom following cursor on hover
  vec2 ptrPos = vec2(uPointer.x * aspect, -uPointer.y);
  float lampGlow = exp(-dot(p - ptrPos, p - ptrPos) * 0.72) * uHover * (1.0 - uPress * 0.6);
  col += albedo * vec3(1.10, 0.94, 0.80) * (0.18 * lampGlow);

  col = acesToneMap(col);
  col = pow(col, vec3(1.0 / 2.2));
  fragColor = vec4(col, 1.0);
}`;

function compileShader(gl: WebGL2RenderingContext, type: number, src: string): WebGLShader | null {
  const shader = gl.createShader(type);
  if (!shader) return null;
  gl.shaderSource(shader, src);
  gl.compileShader(shader);
  if (!gl.getShaderParameter(shader, gl.COMPILE_STATUS)) {
    gl.deleteShader(shader);
    return null;
  }
  return shader;
}

export interface ClayButtonProps extends ButtonHTMLAttributes<HTMLButtonElement> {
  theme: ResolvedTheme;
  children: ReactNode;
}

export function ClayButton({ theme, children, className, disabled, onPointerMove, onPointerEnter, onPointerLeave, onPointerDown, onPointerUp, ...rest }: ClayButtonProps) {
  const buttonRef = useRef<HTMLButtonElement | null>(null);
  const canvasRef = useRef<HTMLCanvasElement | null>(null);
  const [fallback, setFallback] = useState(false);

  const stateRef = useRef({
    dark: theme === "dark" ? 1 : 0,
    targetPtrX: 0,
    targetPtrY: 0,
    ptrX: 0,
    ptrY: 0,
    targetHover: 0,
    hover: 0,
    targetPress: 0,
    press: 0,
    pressVel: 0,
    radiusPx: 8,
    reducedMotion: false,
    wake: () => {},
  });

  useEffect(() => {
    stateRef.current.dark = theme === "dark" ? 1 : 0;
    stateRef.current.wake();
  }, [theme]);

  useEffect(() => {
    const canvas = canvasRef.current;
    const button = buttonRef.current;
    if (!canvas || !button) return;

    const reducedMotion = typeof window !== "undefined" && window.matchMedia?.("(prefers-reduced-motion: reduce)").matches;
    stateRef.current.reducedMotion = Boolean(reducedMotion);

    const gl = canvas.getContext("webgl2", {
      alpha: false,
      antialias: false,
      depth: false,
      stencil: false,
      powerPreference: "low-power",
      preserveDrawingBuffer: false,
    });
    if (!gl) {
      setFallback(true);
      return;
    }

    const vs = compileShader(gl, gl.VERTEX_SHADER, VERTEX_SHADER);
    const fs = compileShader(gl, gl.FRAGMENT_SHADER, FRAGMENT_SHADER);
    if (!vs || !fs) {
      if (vs) gl.deleteShader(vs);
      if (fs) gl.deleteShader(fs);
      setFallback(true);
      return;
    }

    const prog = gl.createProgram();
    if (!prog) {
      gl.deleteShader(vs);
      gl.deleteShader(fs);
      setFallback(true);
      return;
    }
    gl.attachShader(prog, vs);
    gl.attachShader(prog, fs);
    gl.linkProgram(prog);
    gl.deleteShader(vs);
    gl.deleteShader(fs);
    if (!gl.getProgramParameter(prog, gl.LINK_STATUS)) {
      gl.deleteProgram(prog);
      setFallback(true);
      return;
    }

    const vao = gl.createVertexArray();
    const buf = gl.createBuffer();
    gl.bindVertexArray(vao);
    gl.bindBuffer(gl.ARRAY_BUFFER, buf);
    gl.bufferData(gl.ARRAY_BUFFER, new Float32Array([-1, -1, 1, -1, -1, 1, 1, 1]), gl.STATIC_DRAW);
    const aPos = gl.getAttribLocation(prog, "aPos");
    gl.enableVertexAttribArray(aPos);
    gl.vertexAttribPointer(aPos, 2, gl.FLOAT, false, 0, 0);

    const uRes = gl.getUniformLocation(prog, "uRes");
    const uRadiusPx = gl.getUniformLocation(prog, "uRadiusPx");
    const uDark = gl.getUniformLocation(prog, "uDark");
    const uPointer = gl.getUniformLocation(prog, "uPointer");
    const uHover = gl.getUniformLocation(prog, "uHover");
    const uPress = gl.getUniformLocation(prog, "uPress");

    let disposed = false;
    let rafId = 0;
    let lastTs = performance.now();

    const syncSize = () => {
      const rect = button.getBoundingClientRect();
      const dpr = Math.min(window.devicePixelRatio || 1, 2);
      const w = Math.max(2, Math.round(rect.width * dpr));
      const h = Math.max(2, Math.round(rect.height * dpr));
      if (canvas.width !== w || canvas.height !== h) {
        canvas.width = w;
        canvas.height = h;
      }
      const computedRadius = parseFloat(window.getComputedStyle(button).borderTopLeftRadius || "8") || 8;
      stateRef.current.radiusPx = computedRadius * dpr;
    };

    const draw = () => {
      gl.viewport(0, 0, canvas.width, canvas.height);
      gl.useProgram(prog);
      gl.bindVertexArray(vao);
      gl.uniform2f(uRes, canvas.width, canvas.height);
      gl.uniform1f(uRadiusPx, stateRef.current.radiusPx);
      gl.uniform1f(uDark, stateRef.current.dark);
      gl.uniform2f(uPointer, stateRef.current.ptrX, stateRef.current.ptrY);
      gl.uniform1f(uHover, stateRef.current.hover);
      gl.uniform1f(uPress, stateRef.current.press);
      gl.drawArrays(gl.TRIANGLE_STRIP, 0, 4);
    };

    const step = (now: number) => {
      rafId = 0;
      if (disposed) return;
      const dt = Math.min(0.05, Math.max(0.001, (now - lastTs) / 1000));
      lastTs = now;

      const s = stateRef.current;
      if (s.reducedMotion) {
        s.ptrX = 0;
        s.ptrY = 0;
        s.hover = s.targetHover;
        s.press = s.targetPress;
        s.pressVel = 0;
        draw();
        return;
      }

      const k = 1 - Math.exp(-14 * dt);
      s.ptrX += (s.targetPtrX - s.ptrX) * k;
      s.ptrY += (s.targetPtrY - s.ptrY) * k;
      s.hover += (s.targetHover - s.hover) * k;

      // Critically-damped spring for tactile clay press
      const stiffness = 360;
      const damping = 32;
      const force = (s.targetPress - s.press) * stiffness - s.pressVel * damping;
      s.pressVel += force * dt;
      s.press = Math.max(0, Math.min(1.15, s.press + s.pressVel * dt));

      draw();

      const settled =
        Math.abs(s.targetPtrX - s.ptrX) < 0.002 &&
        Math.abs(s.targetPtrY - s.ptrY) < 0.002 &&
        Math.abs(s.targetHover - s.hover) < 0.002 &&
        Math.abs(s.targetPress - s.press) < 0.002 &&
        Math.abs(s.pressVel) < 0.004;

      if (!settled) {
        rafId = window.requestAnimationFrame(step);
      } else {
        s.ptrX = s.targetPtrX;
        s.ptrY = s.targetPtrY;
        s.hover = s.targetHover;
        s.press = s.targetPress;
        s.pressVel = 0;
        draw();
      }
    };

    const wake = () => {
      if (disposed) return;
      if (!rafId) {
        lastTs = performance.now();
        rafId = window.requestAnimationFrame(step);
      }
    };

    stateRef.current.wake = wake;
    syncSize();
    draw();

    const ro = typeof ResizeObserver !== "undefined"
      ? new ResizeObserver(() => {
          syncSize();
          wake();
        })
      : null;
    ro?.observe(button);

    const onContextLost = (event: Event) => {
      event.preventDefault();
      setFallback(true);
    };
    canvas.addEventListener("webglcontextlost", onContextLost);

    return () => {
      disposed = true;
      stateRef.current.wake = () => {};
      if (rafId) window.cancelAnimationFrame(rafId);
      ro?.disconnect();
      canvas.removeEventListener("webglcontextlost", onContextLost);
      gl.deleteBuffer(buf);
      gl.deleteVertexArray(vao);
      gl.deleteProgram(prog);
    };
  }, []);

  const updatePointer = (event: ReactPointerEvent<HTMLButtonElement>) => {
    const rect = buttonRef.current?.getBoundingClientRect();
    if (!rect || rect.width <= 0 || rect.height <= 0) return;
    stateRef.current.targetPtrX = Math.max(-1, Math.min(1, ((event.clientX - rect.left) / rect.width) * 2 - 1));
    stateRef.current.targetPtrY = Math.max(-1, Math.min(1, ((event.clientY - rect.top) / rect.height) * 2 - 1));
    stateRef.current.wake();
  };

  return (
    <button
      ref={buttonRef}
      type={rest.type ?? "button"}
      disabled={disabled}
      className={className ? `clay-button ${className}` : "clay-button"}
      onPointerEnter={(event) => {
        if (!disabled) {
          stateRef.current.targetHover = 1;
          updatePointer(event);
        }
        onPointerEnter?.(event);
      }}
      onPointerMove={(event) => {
        if (!disabled) updatePointer(event);
        onPointerMove?.(event);
      }}
      onPointerLeave={(event) => {
        stateRef.current.targetHover = 0;
        stateRef.current.targetPress = 0;
        stateRef.current.targetPtrX = 0;
        stateRef.current.targetPtrY = 0;
        stateRef.current.wake();
        onPointerLeave?.(event);
      }}
      onPointerDown={(event) => {
        if (!disabled) {
          stateRef.current.targetPress = 1;
          updatePointer(event);
        }
        onPointerDown?.(event);
      }}
      onPointerUp={(event) => {
        stateRef.current.targetPress = 0;
        stateRef.current.wake();
        onPointerUp?.(event);
      }}
      {...rest}
    >
      {!fallback && <canvas ref={canvasRef} className="clay-button-canvas" aria-hidden="true" />}
      <span className="clay-button-label">{children}</span>
    </button>
  );
}
