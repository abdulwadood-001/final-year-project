"""
Pack media/camera.h264 into media/camera.mp4 for the camera's web Live View.

The same H.264 frames as the RTSP stream, copied without re-encoding (browsers play
H.264 Baseline in MP4). 'faststart' puts the index first so playback starts at once.
Needs PyAV at build time only:   pip install av && python rtsp_honeypot/make_mp4.py
"""

import os
from fractions import Fraction

import av

FPS = 12
HERE = os.path.dirname(os.path.abspath(__file__))
SRC = os.path.join(HERE, "media", "camera.h264")
DST = os.path.join(HERE, "media", "camera.mp4")


def main():
    src = av.open(SRC, format="h264")
    vin = src.streams.video[0]
    dst = av.open(DST, "w", format="mp4", options={"movflags": "+faststart"})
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
    print(f"{n} frames -> {DST} ({os.path.getsize(DST)} bytes)")


if __name__ == "__main__":
    main()
