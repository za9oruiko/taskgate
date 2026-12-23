import argparse

import uvicorn

from taskgate.app import create_app
from taskgate.config import Settings

parser = argparse.ArgumentParser()
parser.add_argument("--host", default="127.0.0.1")
parser.add_argument("--port", type=int, default=8000)
args = parser.parse_args()
uvicorn.run(create_app(Settings.from_env()), host=args.host, port=args.port, server_header=False)
