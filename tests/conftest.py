import ast
import importlib
import inspect
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).parent.parent
FIXTURES = Path(__file__).parent / "fixtures"
for script_dir in (ROOT / "skills").glob("*/scripts"):
    sys.path.insert(0, str(script_dir))


def docker_available() -> bool:
    if not shutil.which("docker"):
        return False
    return subprocess.run(["docker", "info"], capture_output=True).returncode == 0


def check_operation_calls(source: str) -> list[str]:
    """
    Find calls to pyinfra operations in generated code with arguments the operation
    doesn't take. Returns a list of problems.
    """
    from pyinfra.api.arguments import all_argument_meta

    problems = []
    for node in ast.walk(ast.parse(source)):
        if not (
            isinstance(node, ast.Call)
            and isinstance(node.func, ast.Attribute)
            and isinstance(node.func.value, ast.Name)
        ):
            continue
        module_name, op_name = node.func.value.id, node.func.attr
        try:
            module = importlib.import_module(f"pyinfra.operations.{module_name}")
        except ImportError:
            continue
        function = getattr(module, op_name, None)
        if function is None:
            problems.append(f"{module_name}.{op_name} doesn't exist")
            continue
        parameters = inspect.signature(getattr(function, "_inner", function)).parameters
        if any(p.kind is inspect.Parameter.VAR_KEYWORD for p in parameters.values()):
            continue  # eg files.template(**data)
        params = set(parameters)
        for keyword in node.keywords:
            if keyword.arg and keyword.arg not in params and keyword.arg not in all_argument_meta:
                problems.append(f"{module_name}.{op_name} has no argument {keyword.arg!r}")
    return problems


@pytest.fixture
def check_calls():
    return check_operation_calls


requires_docker = pytest.mark.skipif(not docker_available(), reason="needs a Docker daemon")
