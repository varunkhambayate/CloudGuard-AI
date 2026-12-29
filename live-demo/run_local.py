"""Start the public demo bound only to localhost; uses your local Ollama optionally."""
import importlib.util
import os
from pathlib import Path
import sys
import uvicorn

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
# The source directory uses the hyphenated repository folder name. Avoid a
# duplicate module or copying source files on the developer workstation.
spec = importlib.util.spec_from_file_location("live_demo", ROOT/"live-demo"/"__init__.py",
                      submodule_search_locations=[str(ROOT/"live-demo")])
pkg = importlib.util.module_from_spec(spec)
sys.modules["live_demo"] = pkg
spec.loader.exec_module(pkg)
os.environ.setdefault("DEMO_LOCAL_OLLAMA", "1")
from live_demo.server import app
uvicorn.run(app, host="127.0.0.1", port=8091, log_level="info")
