"""
Pack the camera clips into MP4 for the camera's web Live View:
media/camera.h264 → camera.mp4 (channel 1), camera_chN.h264 → camera_chN.mp4 (channels 2–4).

The same H.264 frames as the RTSP stream, copied without re-encoding (browsers play
H.264 Baseline in MP4). 'faststart' puts the index first so playback starts at once.
Needs PyAV at build time only:   pip install av && python rtsp_honeypot/make_mp4.py
"""

import os
from fractions import Fraction

import av

FPS = 12
MEDIA = os.path.join(os.path.dirname(os.path.abspath(__file__)), "media")


def convert(src_path, dst_path):
    src = av.open(src_path, format="h264")
    vin = src.streams.video[0]
    dst = av.open(dst_path, "w", format="mp4", options={"movflags": "+faststart"})
    vout = dst.add_stream_from_template(vin)
    vout.time_base = Fraction(1, FPS * 1000)
    n = 0
    for pkt in src.demux(vin):
        if pkt.size == 0:
            continue
        pkt.pts = pkt.dts = n * 1000                      # raw H.264 has no timestamps
        pkt.duration = 1000
        pkt.time_base = vout.time_base
        pkt.stream = vout
        dst.mux(pkt)
        n += 1
    dst.close()
    src.close()
    print(f"{n} frames -> {dst_path} ({os.path.getsize(dst_path)} bytes)")


def main():
    for ch in (1, 2, 3, 4):
        name = "camera" if ch == 1 else f"camera_ch{ch}"
        src = os.path.join(MEDIA, name + ".h264")
        if os.path.exists(src):
            convert(src, os.path.join(MEDIA, name + ".mp4"))


if __name__ == "__main__":
    main()
