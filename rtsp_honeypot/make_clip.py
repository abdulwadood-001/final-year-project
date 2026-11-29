"""
Create rtsp_honeypot/media/camera.h264 – the looped video the fake camera streams.

A synthetic, CCTV-like scene (no real people or places): a dim parking area with a
moving light patch, sensor noise and a timestamp-style bar. H.264 Baseline, 640x360,
12 fps, one keyframe per second, Annex-B byte stream (what RTP packetisation needs).
Needs PyAV + NumPy at build time only:   pip install av numpy && python rtsp_honeypot/make_clip.py
"""

import os

import av
import numpy as np

W, H, FPS, SECONDS = 640, 360, 12, 10
OUT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "media", "camera.h264")


def frame(i, rng):
    y, x = np.mgrid[0:H, 0:W]
    img = 40 + 25 * (y / H) + 8 * np.sin(x / 37.0)                          # dim floor with lane marks
    img[(y > 200) & (y < 205)] += 60
    img[(x % 160 < 6) & (y > 205)] += 45
    cx = 80 + (i * 6) % (W - 160)                                           # a "car light" crossing the scene
    img += 120 * np.exp(-(((x - cx) ** 2) / 900 + ((y - 260) ** 2) / 300))
    img += rng.normal(0, 4, img.shape)                                      # sensor noise
    img[8:26, 8:250] = 20                                                   # OSD bar
    for k in range(10):
        if (i // FPS + k) % 3:
            img[12:22, 14 + k * 22:28 + k * 22] = 200
    g = np.clip(img, 0, 255).astype(np.uint8)
    return np.stack([g, g, (g * 0.95).astype(np.uint8)], axis=2)


def main():
    os.makedirs(os.path.dirname(OUT), exist_ok=True)
    rng = np.random.default_rng(1)
    out = av.open(OUT, "w", format="h264")
    s = out.add_stream("libx264", rate=FPS)
    s.width, s.height, s.pix_fmt = W, H, "yuv420p"
    s.options = {"profile": "baseline", "level": "3.1", "g": str(FPS), "keyint_min": str(FPS), "bf": "0",
                 "crf": "30", "preset": "medium", "x264-params": "repeat-headers=1:scenecut=0"}
    for i in range(FPS * SECONDS):
        vf = av.VideoFrame.from_ndarray(frame(i, rng), format="rgb24")
        for p in s.encode(vf):
            out.mux(p)
    for p in s.encode():
        out.mux(p)
    out.close()
    print(f"{OUT}: {os.path.getsize(OUT)} bytes")


if __name__ == "__main__":
    main()
