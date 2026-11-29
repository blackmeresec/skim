#!/usr/bin/env python3
# /// script
# requires-python = ">=3.11"
# dependencies = [
#   "requests==2.31.0",
#   'rich==13.7.0',  # a comment, and a ] in it
#   "httpx>=0.26",
#   "attrs[tests]==23.2.0",
#   "git+https://github.com/someone/thing",
# ]
# [tool.uv]
# dependencies = ["ignored==1.0.0"]
# ///

import requests

print(requests.get("https://example.com").status_code)

# /// script
# dependencies = ["never-closed==1.0.0"]
