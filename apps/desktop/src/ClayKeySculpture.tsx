// SPDX-FileCopyrightText: 2026 Open Secret Manager contributors
// SPDX-License-Identifier: GPL-3.0-only
// Interactive WebGL2 GLSL SDF sculpture of Icon D (matte terracotta clay tray
// with a glazed white porcelain key) for the locked/unlock hero state.
// Uses zero external 3D libraries, sleeps at 0% GPU once motion settles, and
// falls back cleanly to <BrandMark /> when WebGL2 or motion is unavailable.
import { useEffect, useRef, useState } from "react";
import { BrandMark } from "./BrandMark";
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
uniform float uDark;     // 0.0 = light gallery, 1.0 = dark obsidian
uniform vec2  uPointer;  // normalized -1..1
uniform float uPress;    // 0..1 key press depth
uniform float uTurn;     // 0..1 unlock key rotation

float hash31(vec3 p) {
  p = fract(p * 0.1031);
  p += dot(p, p.yzx + 33.33);
  return fract((p.x + p.y) * p.z);
}

float noise3(vec3 p) {
  vec3 i = floor(p);
  vec3 f = fract(p);
  vec3 u = f * f * (3.0 - 2.0 * f);
  return mix(
    mix(mix(hash31(i + vec3(0,0,0)), hash31(i + vec3(1,0,0)), u.x),
        mix(hash31(i + vec3(0,1,0)), hash31(i + vec3(1,1,0)), u.x), u.y),
    mix(mix(hash31(i + vec3(0,0,1)), hash31(i + vec3(1,0,1)), u.x),
        mix(hash31(i + vec3(0,1,1)), hash31(i + vec3(1,1,1)), u.x), u.y),
    u.z
  );
}

float clayHeight(vec3 p) {
  float n1 = noise3(p * 42.0);
  float n2 = noise3(p * 118.0);
  float n3 = noise3(p * 260.0);
  float pore = smoothstep(0.84, 0.96, noise3(p * 168.0 + 19.3));
  return n1 * 0.26 + n2 * 0.36 + n3 * 0.38 - pore * 0.52;
}

mat2 rot(float a) {
  float c = cos(a), s = sin(a);
  return mat2(c, -s, s, c);
}

float smin(float a, float b, float k) {
  float h = clamp(0.5 + 0.5 * (b - a) / k, 0.0, 1.0);
  return mix(b, a, h) - k * h * (1.0 - h);
}

float smax(float a, float b, float k) {
  return -smin(-a, -b, k);
}

float sdRoundBox(vec3 p, vec3 b, float r) {
  vec3 q = abs(p) - b;
  return length(max(q, 0.0)) + min(max(q.x, max(q.y, q.z)), 0.0) - r;
}

float sdCapsule(vec3 p, vec3 a, vec3 b, float r) {
  vec3 pa = p - a, ba = b - a;
  float h = clamp(dot(pa, ba) / dot(ba, ba), 0.0, 1.0);
  return length(pa - ba * h) - r;
}

float sdTorusY(vec3 p, vec2 t) {
  vec2 q = vec2(length(p.xz) - t.x, p.y);
  return length(q) - t.y;
}

float sdSquircleBox(vec3 p, vec2 halfSize, float h, float cornerR, float edgeR) {
  vec2 q = abs(p.xz) - (halfSize - cornerR);
  float d2 = length(max(q, 0.0)) + min(max(q.x, q.y), 0.0) - cornerR;
  vec2 w = vec2(d2, abs(p.y) - h);
  return min(max(w.x, w.y), 0.0) + length(max(w, 0.0)) - edgeR;
}

vec2 opU(vec2 a, vec2 b) { return a.x < b.x ? a : b; }

vec2 map(vec3 p) {
  vec2 res = vec2(p.y, 0.0);

  // Recessed kiln-fired terracotta squircle tray
  vec3 tp = p - vec3(0.0, 0.145 - uPress * 0.012, 0.0);
  float outerTray = sdSquircleBox(tp, vec2(1.04, 1.04), 0.095, 0.30, 0.052);
  float innerCut  = sdSquircleBox(tp - vec3(0.0, 0.14, 0.0), vec2(0.90, 0.90), 0.12, 0.23, 0.055);
  float tray = smax(outerTray, -innerCut, 0.052);
  res = opU(res, vec2(tray, 1.0));

  // Glossy-satin porcelain-white 45-degree minimalist key
  vec3 kp = p - vec3(0.0, 0.22 - uPress * 0.042, 0.0);
  float angle = -0.785398 + uTurn * 1.570796;
  kp.xz = rot(angle) * kp.xz;
  kp.x += 0.06;

  float bow = sdTorusY(kp - vec3(-0.34, 0.0, 0.0), vec2(0.225, 0.088));
  bow = smax(bow, abs(kp.y) - 0.072, 0.032);
  float shaft = sdCapsule(kp, vec3(-0.14, 0.0, 0.0), vec3(0.56, 0.0, 0.0), 0.076);
  shaft = smax(shaft, abs(kp.y) - 0.072, 0.028);
  float bit1 = sdRoundBox(kp - vec3(0.47, 0.0, 0.14), vec3(0.052, 0.044, 0.095), 0.028);
  float bit2 = sdRoundBox(kp - vec3(0.28, 0.0, 0.115), vec3(0.050, 0.044, 0.070), 0.028);

  float key = smin(bow, shaft, 0.065);
  key = smin(key, bit1, 0.038);
  key = smin(key, bit2, 0.038);
  return opU(res, vec2(key, 2.0));
}

vec3 calcNormal(vec3 p) {
  const float e = 0.0014;
  vec2 k = vec2(1.0, -1.0);
  return normalize(
    k.xyy * map(p + k.xyy * e).x +
    k.yyx * map(p + k.yyx * e).x +
    k.yxy * map(p + k.yxy * e).x +
    k.xxx * map(p + k.xxx * e).x
  );
}

vec3 perturbClayNormal(vec3 p, vec3 N, float strength) {
  float eps = 0.0045;
  float h0 = clayHeight(p);
  vec3 grad = vec3(
    clayHeight(p + vec3(eps, 0.0, 0.0)) - h0,
    clayHeight(p + vec3(0.0, eps, 0.0)) - h0,
    clayHeight(p + vec3(0.0, 0.0, eps)) - h0
  ) / eps;
  grad -= N * dot(grad, N);
  return normalize(N - grad * strength);
}

float calcSoftShadow(vec3 ro, vec3 rd, float mint, float maxt, float k) {
  float res = 1.0;
  float t = mint;
  for (int i = 0; i < 32; i++) {
    float h = map(ro + rd * t).x;
    res = min(res, k * h / t);
    t += clamp(h, 0.016, 0.14);
    if (res < 0.005 || t > maxt) break;
  }
  return clamp(res, 0.0, 1.0);
}

float calcAO(vec3 pos, vec3 nor) {
  float occ = 0.0;
  float sca = 1.0;
  for (int i = 0; i < 5; i++) {
    float h = 0.016 + 0.055 * float(i);
    float d = map(pos + h * nor).x;
    occ += (h - d) * sca;
    sca *= 0.72;
  }
  return clamp(1.0 - 2.35 * occ, 0.0, 1.0);
}

float orenNayar(vec3 L, vec3 V, vec3 N, float rough) {
  float NdotL = max(dot(N, L), 0.0);
  float NdotV = max(dot(N, V), 0.0);
  float s2 = rough * rough;
  float A = 1.0 - 0.5 * (s2 / (s2 + 0.33));
  float B = 0.45 * (s2 / (s2 + 0.09));
  float gamma = dot(normalize(V - N * NdotV + 1e-4), normalize(L - N * NdotL + 1e-4));
  float alpha = max(acos(clamp(NdotL, -1.0, 1.0)), acos(clamp(NdotV, -1.0, 1.0)));
  float beta  = min(acos(clamp(NdotL, -1.0, 1.0)), acos(clamp(NdotV, -1.0, 1.0)));
  return NdotL * (A + B * max(0.0, gamma) * sin(alpha) * tan(beta));
}

float ggxSpec(vec3 N, vec3 V, vec3 L, float rough) {
  vec3 H = normalize(V + L);
  float NdotH = max(dot(N, H), 0.0);
  float NdotV = max(dot(N, V), 0.001);
  float NdotL = max(dot(N, L), 0.001);
  float a = rough * rough;
  float a2 = a * a;
  float d = (NdotH * NdotH * (a2 - 1.0) + 1.0);
  float D = a2 / (3.14159265 * d * d);
  float k = (rough + 1.0) * (rough + 1.0) / 8.0;
  float G = (NdotV / (NdotV * (1.0 - k) + k)) * (NdotL / (NdotL * (1.0 - k) + k));
  float F = 0.045 + 0.955 * pow(1.0 - max(dot(H, V), 0.0), 5.0);
  return (D * G * F) / (4.0 * NdotV * NdotL + 0.001);
}

vec3 studioEnv(vec3 R) {
  float up = clamp(R.y * 0.5 + 0.5, 0.0, 1.0);
  vec3 baseEnv = mix(vec3(0.76, 0.74, 0.72), vec3(0.99, 0.985, 0.975), up);
  vec3 sbDir = normalize(vec3(-0.52 + uPointer.x * 0.35, 0.78, -0.45 + uPointer.y * 0.35));
  float softbox = smoothstep(0.76, 0.96, dot(R, sbDir));
  vec3 fillDir = normalize(vec3(0.74, 0.46, 0.54));
  float fillBox = smoothstep(0.84, 0.97, dot(R, fillDir)) * 0.42;
  return baseEnv + vec3(1.0, 0.985, 0.96) * softbox * 0.75 + vec3(0.92, 0.95, 1.0) * fillBox;
}

void main() {
  vec2 uv = (gl_FragCoord.xy - 0.5 * uRes) / min(uRes.x, uRes.y);
  float camDist = 5.45;
  vec3 target = vec3(0.0, 0.14, 0.0);
  vec3 ro = vec3(
    uPointer.x * 0.52,
    camDist * 0.94,
    camDist * 0.30 + uPointer.y * 0.38
  );
  vec3 fw = normalize(target - ro);
  vec3 rt = normalize(cross(fw, vec3(0.0, 1.0, 0.0)));
  vec3 up = cross(rt, fw);
  vec3 rd = normalize(fw * 1.35 + rt * uv.x + up * uv.y);

  float t = 0.0;
  float matId = -1.0;
  for (int i = 0; i < 84; i++) {
    vec2 h = map(ro + rd * t);
    if (h.x < 0.0009) {
      matId = h.y;
      break;
    }
    t += h.x * 0.88;
    if (t > 14.0) break;
  }

  if (matId < 0.0) {
    fragColor = vec4(0.0);
    return;
  }

  vec3 pos = ro + rd * t;
  vec3 V = -rd;
  vec3 Ngeom = calcNormal(pos);
  vec3 keyLightPos = vec3(-2.3 + uPointer.x * 1.5, 3.85, -1.85 + uPointer.y * 1.4);
  vec3 L = normalize(keyLightPos - pos);
  vec3 Lfill = normalize(vec3(2.4, 2.2, 2.0));

  float shadow = calcSoftShadow(pos + Ngeom * 0.0035, L, 0.02, 4.0, 5.8);
  float ao = calcAO(pos, Ngeom);

  // Transparent shadow catcher on floor so the clay object floats seamlessly on Light or Dark UI!
  // Note: uv spans [-0.5, +0.5], so fade smoothly to 0 before reaching the 0.5 canvas boundary.
  if (matId < 0.5) {
    float radialFade = smoothstep(1.78, 1.02, length(pos.xz));
    float frameFade = smoothstep(0.49, 0.38, max(abs(uv.x), abs(uv.y)));
    float shadowMask = clamp((1.0 - shadow) * 0.42 + (1.0 - ao) * 0.55, 0.0, 1.0) * radialFade * frameFade;
    vec3 shColor = mix(vec3(0.24, 0.12, 0.07), vec3(0.0, 0.0, 0.0), uDark);
    float alpha = shadowMask * mix(0.42, 0.62, uDark);
    fragColor = vec4(shColor * alpha, alpha);
    return;
  }

  vec3 clayBase = pow(vec3(0.78, 0.42, 0.28), vec3(2.2));
  vec3 porcBase = pow(vec3(0.97, 0.962, 0.945), vec3(2.2));
  vec3 col;

  if (matId < 1.5) {
    // Matte kiln-fired terracotta clay with 3D micro-grain normal perturbation
    vec3 N = perturbClayNormal(pos, Ngeom, 0.0036);
    float kiln = noise3(pos * 4.4);
    float grogDark = smoothstep(0.83, 0.95, noise3(pos * 185.0 + 7.1));
    float grogLite = smoothstep(0.87, 0.97, noise3(pos * 220.0 + 41.7));
    vec3 albedo = clayBase * mix(0.91, 1.11, kiln);
    albedo = mix(albedo, albedo * 0.48, grogDark * 0.50);
    albedo = mix(albedo, albedo * 1.42 + vec3(0.03), grogLite * 0.30);

    float diffKey = orenNayar(L, V, N, 0.92);
    float diffFill = orenNayar(Lfill, V, N, 0.86) * 0.34;
    float claySheen = ggxSpec(N, V, L, 0.65) * 0.14;
    float fres = pow(1.0 - max(dot(N, V), 0.0), 3.0) * 0.16;

    col = albedo * (0.34 * ao + diffKey * mix(0.30, 1.0, shadow) * 1.06 + diffFill * ao);
    col += vec3(1.0, 0.92, 0.85) * claySheen * shadow;
    col += albedo * fres * (0.45 + 0.55 * ao);
  } else {
    // Glossy-satin glazed bone-white porcelain key
    vec3 N = perturbClayNormal(pos, Ngeom, 0.00018);
    float wrap = clamp((dot(N, L) + 0.42) / 1.42, 0.0, 1.0);
    float fillWrap = clamp((dot(N, Lfill) + 0.35) / 1.35, 0.0, 1.0) * 0.28;
    float specKey  = ggxSpec(N, V, L, 0.12);
    float specFill = ggxSpec(N, V, Lfill, 0.20) * 0.38;
    vec3 R = reflect(-V, N);
    float fres = 0.04 + 0.38 * pow(1.0 - max(dot(N, V), 0.0), 4.0);
    vec3 envRefl = studioEnv(R);
    float downFacing = clamp(-Ngeom.y * 0.5 + 0.5, 0.0, 1.0);
    vec3 giBounce = clayBase * downFacing * (0.36 + 0.32 * (1.0 - ao));
    float sss = pow(clamp(dot(V, -L + N * 0.45), 0.0, 1.0), 2.5) * 0.18;

    vec3 diffCol = porcBase * (0.38 * ao + wrap * mix(0.45, 1.0, shadow) * 0.72 + fillWrap * ao);
    diffCol += giBounce * 0.42 + vec3(1.0, 0.90, 0.80) * sss * porcBase;
    col = mix(diffCol, envRefl, fres * 0.65)
        + vec3(1.0, 0.99, 0.97) * (specKey * shadow * 0.95 + specFill);
  }

  col = (col * (2.51 * col + 0.03)) / (col * (2.43 * col + 0.59) + 0.14);
  col = pow(clamp(col, 0.0, 1.0), vec3(1.0 / 2.2));
  fragColor = vec4(col, 1.0);
}`;

function stepSpring(cur: number, vel: number, target: number, stiffness: number, damping: number, dt: number): [number, number] {
  const force = (target - cur) * stiffness - vel * damping;
  const nextVel = vel + force * dt;
  return [cur + nextVel * dt, nextVel];
}

export function ClayKeySculpture({
  theme,
  unlocking = false,
  onPress,
}: {
  theme: ResolvedTheme;
  unlocking?: boolean;
  onPress?: () => void;
}) {
  const canvasRef = useRef<HTMLCanvasElement>(null);
  const [fallback, setFallback] = useState(false);
  const darkRef = useRef(theme === "dark" ? 1 : 0);
  const turnTargetRef = useRef(unlocking ? 1 : 0);
  const wakeRef = useRef<(() => void) | null>(null);
  const onPressRef = useRef(onPress);
  onPressRef.current = onPress;

  useEffect(() => {
    darkRef.current = theme === "dark" ? 1 : 0;
    wakeRef.current?.();
  }, [theme]);

  useEffect(() => {
    turnTargetRef.current = unlocking ? 1 : 0;
    wakeRef.current?.();
  }, [unlocking]);

  useEffect(() => {
    if (typeof window === "undefined") return;
    if (window.matchMedia?.("(prefers-reduced-motion: reduce)").matches) {
      setFallback(true);
      return;
    }
    const canvas = canvasRef.current;
    if (!canvas) return;
    const gl = canvas.getContext("webgl2", {
      alpha: true,
      premultipliedAlpha: true,
      antialias: false,
      powerPreference: "default",
    });
    if (!gl) {
      setFallback(true);
      return;
    }

    const compile = (type: number, source: string) => {
      const shader = gl.createShader(type);
      if (!shader) return null;
      gl.shaderSource(shader, source);
      gl.compileShader(shader);
      if (!gl.getShaderParameter(shader, gl.COMPILE_STATUS)) {
        gl.deleteShader(shader);
        return null;
      }
      return shader;
    };

    const vs = compile(gl.VERTEX_SHADER, VERTEX_SHADER);
    const fs = compile(gl.FRAGMENT_SHADER, FRAGMENT_SHADER);
    const program = gl.createProgram();
    if (!vs || !fs || !program) {
      if (vs) gl.deleteShader(vs);
      if (fs) gl.deleteShader(fs);
      if (program) gl.deleteProgram(program);
      setFallback(true);
      return;
    }
    gl.attachShader(program, vs);
    gl.attachShader(program, fs);
    gl.linkProgram(program);
    gl.deleteShader(vs);
    gl.deleteShader(fs);
    if (!gl.getProgramParameter(program, gl.LINK_STATUS)) {
      gl.deleteProgram(program);
      setFallback(true);
      return;
    }
    gl.useProgram(program);

    const buffer = gl.createBuffer();
    gl.bindBuffer(gl.ARRAY_BUFFER, buffer);
    gl.bufferData(gl.ARRAY_BUFFER, new Float32Array([-1, -1, 1, -1, -1, 1, 1, 1]), gl.STATIC_DRAW);
    const locPos = gl.getAttribLocation(program, "aPos");
    gl.enableVertexAttribArray(locPos);
    gl.vertexAttribPointer(locPos, 2, gl.FLOAT, false, 0, 0);

    const uRes = gl.getUniformLocation(program, "uRes");
    const uDark = gl.getUniformLocation(program, "uDark");
    const uPointer = gl.getUniformLocation(program, "uPointer");
    const uPress = gl.getUniformLocation(program, "uPress");
    const uTurn = gl.getUniformLocation(program, "uTurn");

    const ptrTarget = [0, 0];
    const ptrCur = [0, 0];
    let pressCur = 0;
    let pressVel = 0;
    let pressTarget = 0;
    let turnCur = turnTargetRef.current;
    let turnVel = 0;
    let rafId = 0;
    let lastTs = performance.now();
    let idleFrames = 0;
    let disposed = false;

    const syncSize = () => {
      const dpr = Math.min(window.devicePixelRatio || 1, 2);
      const w = Math.max(1, Math.round(canvas.clientWidth * dpr));
      const h = Math.max(1, Math.round(canvas.clientHeight * dpr));
      if (canvas.width !== w || canvas.height !== h) {
        canvas.width = w;
        canvas.height = h;
        gl.viewport(0, 0, w, h);
      }
    };

    const drawFrame = (ts: number) => {
      if (disposed) return;
      const dt = Math.min(0.033, Math.max(0.004, (ts - lastTs) / 1000));
      lastTs = ts;

      ptrCur[0] += (ptrTarget[0] - ptrCur[0]) * Math.min(1, dt * 10);
      ptrCur[1] += (ptrTarget[1] - ptrCur[1]) * Math.min(1, dt * 10);
      [pressCur, pressVel] = stepSpring(pressCur, pressVel, pressTarget, 320, 24, dt);
      [turnCur, turnVel] = stepSpring(turnCur, turnVel, turnTargetRef.current, 150, 17, dt);

      syncSize();
      gl.clearColor(0, 0, 0, 0);
      gl.clear(gl.COLOR_BUFFER_BIT);
      gl.uniform2f(uRes, canvas.width, canvas.height);
      gl.uniform1f(uDark, darkRef.current);
      gl.uniform2f(uPointer, ptrCur[0], ptrCur[1]);
      gl.uniform1f(uPress, pressCur);
      gl.uniform1f(uTurn, turnCur);
      gl.drawArrays(gl.TRIANGLE_STRIP, 0, 4);

      const motion =
        Math.abs(ptrTarget[0] - ptrCur[0]) +
        Math.abs(ptrTarget[1] - ptrCur[1]) +
        Math.abs(pressTarget - pressCur) +
        Math.abs(pressVel) +
        Math.abs(turnTargetRef.current - turnCur) +
        Math.abs(turnVel);

      if (motion < 0.0008 && pressTarget === 0) {
        idleFrames += 1;
        if (idleFrames > 12) {
          rafId = 0;
          return;
        }
      } else {
        idleFrames = 0;
      }
      rafId = window.requestAnimationFrame(drawFrame);
    };

    const wake = () => {
      if (disposed) return;
      idleFrames = 0;
      if (!rafId) {
        lastTs = performance.now();
        rafId = window.requestAnimationFrame(drawFrame);
      }
    };
    wakeRef.current = wake;

    const onPointerMove = (event: PointerEvent) => {
      const rect = canvas.getBoundingClientRect();
      if (rect.width === 0 || rect.height === 0) return;
      const cx = rect.left + rect.width * 0.5;
      const cy = rect.top + rect.height * 0.5;
      ptrTarget[0] = Math.max(-1, Math.min(1, (event.clientX - cx) / 260));
      ptrTarget[1] = Math.max(-1, Math.min(1, (event.clientY - cy) / 260));
      wake();
    };

    const onPointerDown = (event: PointerEvent) => {
      const rect = canvas.getBoundingClientRect();
      const dx = event.clientX - (rect.left + rect.width * 0.5);
      const dy = event.clientY - (rect.top + rect.height * 0.5);
      if (Math.hypot(dx, dy) > rect.width * 0.36) return;
      pressTarget = 1;
      wake();
    };

    const onPointerUp = () => {
      if (pressTarget > 0) {
        pressTarget = 0;
        wake();
        onPressRef.current?.();
      }
    };

    const onPointerCancel = () => {
      pressTarget = 0;
      wake();
    };

    window.addEventListener("pointermove", onPointerMove, { passive: true });
    window.addEventListener("resize", wake, { passive: true });
    canvas.addEventListener("pointerdown", onPointerDown);
    window.addEventListener("pointerup", onPointerUp);
    window.addEventListener("pointercancel", onPointerCancel);
    wake();

    return () => {
      disposed = true;
      wakeRef.current = null;
      if (rafId) window.cancelAnimationFrame(rafId);
      window.removeEventListener("pointermove", onPointerMove);
      window.removeEventListener("resize", wake);
      canvas.removeEventListener("pointerdown", onPointerDown);
      window.removeEventListener("pointerup", onPointerUp);
      window.removeEventListener("pointercancel", onPointerCancel);
      gl.deleteBuffer(buffer);
      gl.deleteProgram(program);
    };
  }, []);

  if (fallback) {
    return (
      <div className="unlock-sculpture unlock-sculpture-fallback" aria-hidden="true">
        <BrandMark size={84} />
      </div>
    );
  }

  return (
    <div className="unlock-sculpture" aria-hidden="true">
      <canvas ref={canvasRef} className="unlock-sculpture-canvas" />
    </div>
  );
}
