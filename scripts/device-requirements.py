"""Print the device-only dependency specifiers from the project metadata."""
from pathlib import Path
import tomllib

project = Path(__file__).resolve().parents[1] / 'pyproject.toml'
with project.open('rb') as fh:
    print('\n'.join(tomllib.load(fh)['project']['optional-dependencies']['device']))
