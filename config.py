"""Runtime configuration for the standalone TSTBench release."""

from pathlib import Path


PROJECT_ROOT = Path(__file__).resolve().parent
DOCKER_DIR = PROJECT_ROOT / "docker"
DOCKER_IMAGE_NAME = "tstbench-opencode"
