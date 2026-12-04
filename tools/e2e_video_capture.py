#!/usr/bin/env python3
"""End-to-end `capture: video` with the REAL binaries (yt-dlp, ffprobe, ffmpeg, whisper-cli and a ggml model), through the real
namespace, loopback bridge and egress proxy: the proof the stub-binary tests (tests_fetcher/test_video.py) cannot give.

    python tools/e2e_video_capture.py URL OUT_DIR [--model PATH] [--ytdlp BIN] [--ffmpeg BIN] [--ffprobe BIN] [--whisper BIN]

Writes OUT_DIR/manifest.json, transcript.txt, info.json, the frames, frames.txt (the frame list) and summary.json (the
manifest's video block, the first 5 transcript lines, the frame count, the time taken). Uses no key; the URL must be public.
Settings not given come from the environment as the service reads them (FETCHER_VIDEO_TIMEOUT_S, FETCHER_RESOLVERS, ...).
"""
import argparse
import json
import os
import pathlib
import sys
import time

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from claim_fetcher import capture as C  # noqa: E402


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("url")
    ap.add_argument("out")
    ap.add_argument("--model")
    ap.add_argument("--ytdlp")
    ap.add_argument("--ffmpeg")
    ap.add_argument("--ffprobe")
    ap.add_argument("--whisper")
    args = ap.parse_args(argv)
    s = C.Settings.from_env()
    for attr, val in (("whisper_model", args.model), ("ytdlp_bin", args.ytdlp), ("ffmpeg_bin", args.ffmpeg),
                      ("ffprobe_bin", args.ffprobe), ("whisper_bin", args.whisper)):
        if val:
            setattr(s, attr, val)
    out = pathlib.Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    t0 = time.monotonic()
    try:
        r = C.capture_sync(args.url, capture="video", settings=s)
    except C.CaptureError as e:
        answer = {"error": e.code, "detail": e.detail, "manifest": e.manifest}
        (out / "error.json").write_text(json.dumps(answer, indent=1, sort_keys=True))
        print(json.dumps(answer, indent=1, sort_keys=True))
        return 4
    took = round(time.monotonic() - t0, 1)
    (out / "manifest.json").write_text(json.dumps(r.manifest, indent=1, sort_keys=True))
    for name, blob in r.files.items():
        (out / name).write_bytes(blob)
    frames = [f["name"] for f in r.manifest["files"] if f["name"].startswith("frame-")]
    (out / "frames.txt").write_text("".join(f + "\n" for f in frames))
    summary = {"url": args.url, "seconds": took, "video": r.manifest["video"],
               "transcript_first_5": r.files["transcript.txt"].decode("utf-8").splitlines()[:5], "frame_count": len(frames),
               "files": len(r.manifest["files"]), "fetcher_browser": r.manifest["fetcher"]["browser"],
               "robots": r.manifest["robots"], "resolved_ips": r.manifest["resolved_ips"],
               "hosts_through_proxy": sorted({e.get("host") for e in r.proxy_log if e.get("host")})}
    (out / "summary.json").write_text(json.dumps(summary, indent=1, sort_keys=True))
    print(json.dumps(summary, indent=1, sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main())
