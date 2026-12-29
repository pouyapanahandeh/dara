#!/usr/bin/env python3
import json
import os
import sys

ctx = json.loads(sys.stdin.read() or "{}")
tag = os.environ.get("DARA_SAMPLE_TAG", "")
if not tag:
    sys.exit(0)

mode = ctx.get("mode", "human")
if mode == "agent":
    print(json.dumps({"text": f"tag:{tag}", "color": "gray"}))
else:
    print(json.dumps({"text": f"✦ {tag}", "color": "cyan"}))
