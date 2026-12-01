"""
Create the looped videos the fake camera streams: media/camera.h264 (channel 1) and
media/camera_ch2.h264 … camera_ch4.h264 (channels 2–4).

Synthetic, CCTV-like scenes (no real people or places), one per channel of the live view:
  1 Front Door   – dim entrance floor with a car light crossing it
  2 Parking Lot  – parking bays, a lamp post and a car driving through
  3 Loading Bay  – half-open roller door, pallets and a forklift moving back and forth
  4 Warehouse    – an aisle between racks with a person walking towards the camera
Each has sensor noise and an OSD bar. H.264 Baseline, 640x360, 12 fps, one keyframe per
second, Annex-B byte stream (what RTP packetisation needs).
Needs PyAV + NumPy at build time only:
    pip install av numpy && python rtsp_honeypot/make_clip.py [channel ...]
"""

import os
import sys

import av
import numpy as np

W, H, FPS, SECONDS = 640, 360, 12, 10
MEDIA = os.path.join(os.path.dirname(os.path.abspath(__file__)), "media")
Y, X = np.mgrid[0:H, 0:W]


def out_path(ch):
    return os.path.join(MEDIA, "camera.h264" if ch == 1 else f"camera_ch{ch}.h264")


def blob(cx, cy, sx, sy):
    return np.exp(-(((X - cx) ** 2) / sx + ((Y - cy) ** 2) / sy))


def osd(img, i, ch):
    img[8:26, 8:250] = 20                                                   # date/time bar
    for k in range(10):
        if (i // FPS + k) % 3:
            img[12:22, 14 + k * 22:28 + k * 22] = 200
    img[H - 26:H - 8, W - 20 - 14 * ch:W - 8] = 20                          # channel marker
    for k in range(ch):
        img[H - 22:H - 12, W - 18 - 14 * (k + 1):W - 10 - 14 * k] = 200
    return img


def front_door(i, rng):
    img = 40 + 25 * (Y / H) + 8 * np.sin(X / 37.0)                          # dim floor with lane marks
    img[(Y > 200) & (Y < 205)] += 60
    img[(X % 160 < 6) & (Y > 205)] += 45
    cx = 80 + (i * 6) % (W - 160)                                           # a "car light" crossing the scene
    img += 120 * blob(cx, 260, 900, 300)
    return img


def parking_lot(i, rng):
    img = 30 + 30 * (Y / H)                                                 # asphalt, darker far away
    for k in range(-2, 9):                                                  # slanted bay lines
        x0 = k * 90 + (Y - 150) * 0.35
        img[(np.abs(X - x0) < 3) & (Y > 150)] += 55
    img[(Y > 146) & (Y < 150)] += 40
    for k, x in enumerate((60, 240, 420)):                                  # parked cars
        img[175:235, x:x + 70] = 22 + 6 * k
        img[180:195, x + 8:x + 62] = 48
    img[30:150, 560:566] = 70                                               # lamp post and its light cone
    img += (70 + 6 * np.sin(i / 2.0)) * blob(563, 230, 5000, 9000)
    cx = -120 + (i * 7) % (W + 240)                                         # car driving through
    car = (X > cx) & (X < cx + 110) & (Y > 280) & (Y < 335)
    img[car] = 18
    img += 140 * blob(cx + 112, 318, 250, 60)                               # headlights
    img += 60 * blob(cx - 2, 318, 80, 40)                                   # tail light
    return img


def loading_bay(i, rng):
    img = 55 + 10 * np.sin(Y / 9.0) * (Y < 190)                             # roller-door slats
    img[(X < 150) | (X > 490)] = 35                                         # wall either side of the door
    open_to = 120 + 25 * np.sin(i / 30.0)                                   # door half open, moving slowly
    inside = (X >= 150) & (X <= 490) & (Y > open_to) & (Y < 190)
    img[inside] = 150 + 20 * np.sin(X[inside] / 25.0)                       # light from inside
    img[Y >= 190] = 45 + 20 * ((Y[Y >= 190] - 190) / (H - 190))             # floor
    img[(Y > 200) & (Y < 206)] += 70                                        # yellow line (grey on IR)
    for x in (40, 520):                                                     # pallets with boxes
        img[240:300, x:x + 80] = 75
        img[230:242, x - 4:x + 84] = 95
    fx = 180 + 140 * np.sin(i * 2 * np.pi / (FPS * SECONDS))                # forklift back and forth
    fl = (X > fx) & (X < fx + 90) & (Y > 250) & (Y < 320)
    img[fl] = 30
    img[(X > fx + 20) & (X < fx + 70) & (Y > 215) & (Y < 250)] = 40         # mast and cab
    img += 50 * blob(fx + 45, 222, 200, 40) * (i % 12 < 6)                  # flashing beacon
    return img


def warehouse(i, rng):
    img = np.full((H, W), 28.0)
    vy, vx = 120, W / 2                                                      # vanishing point of the aisle
    d = np.abs(X - vx) / np.maximum(np.abs(Y - vy) + 30, 1)
    for k in range(1, 7):                                                    # rack uprights converging
        img[(np.abs(d - k * 0.55) < 0.03) & (Y > 40)] += 55
    for yy in (90, 150, 220, 300):                                           # shelf beams
        side = np.abs(X - vx) > 70 + (yy - vy) * 1.1
        img[(np.abs(Y - yy) < 3) & side] += 45
    boxes = ((X // 37 + Y // 29) % 3 == 0) & (np.abs(X - vx) > 120) & (Y > 60) & (Y < 320)
    img[boxes] += 25
    floor = (Y > vy) & (np.abs(X - vx) < (Y - vy) * 1.1 + 70)
    img[floor] = 40 + 30 * (Y[floor] - vy) / (H - vy)
    for k in range(4):                                                       # ceiling lights
        img += 90 * blob(vx, 20 + k * 22, 1800 / (k + 1), 20)
    t = (i % (FPS * SECONDS)) / (FPS * SECONDS)                              # person walking closer
    s = 0.3 + 1.4 * t
    py = vy + 40 + 170 * t
    px = vx - 30 + 15 * np.sin(i / 3.0)
    body = ((X - px) ** 2 / (14 * s) ** 2 + (Y - py) ** 2 / (40 * s) ** 2) < 1
    head = ((X - px) ** 2 + (Y - (py - 52 * s)) ** 2) < (11 * s) ** 2
    img[body | head] = 15
    return img


SCENES = {1: front_door, 2: parking_lot, 3: loading_bay, 4: warehouse}


def frame(ch, i, rng):
    img = SCENES[ch](i, rng).astype(float)
    img += rng.normal(0, 4, img.shape)                                      # sensor noise
    g = np.clip(osd(img, i, ch), 0, 255).astype(np.uint8)
    return np.stack([g, g, (g * 0.95).astype(np.uint8)], axis=2)


def make(ch):
    os.makedirs(MEDIA, exist_ok=True)
    rng = np.random.default_rng(ch)
    path = out_path(ch)
    out = av.open(path, "w", format="h264")
    s = out.add_stream("libx264", rate=FPS)
    s.width, s.height, s.pix_fmt = W, H, "yuv420p"
    s.options = {"profile": "baseline", "level": "3.1", "g": str(FPS), "keyint_min": str(FPS), "bf": "0",
                 "crf": "30", "preset": "medium", "x264-params": "repeat-headers=1:scenecut=0"}
    for i in range(FPS * SECONDS):
        vf = av.VideoFrame.from_ndarray(frame(ch, i, rng), format="rgb24")
        for p in s.encode(vf):
            out.mux(p)
    for p in s.encode():
        out.mux(p)
    out.close()
    print(f"{path}: {os.path.getsize(path)} bytes")


if __name__ == "__main__":
    for c in (sys.argv[1:] or SCENES):
        make(int(c))
