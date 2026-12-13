import json

from . import call_tool


def invoke(name: str, arguments: dict) -> tuple[str, bool]:
    try:
        if not isinstance(arguments, dict):
            raise TypeError("Expected object")
        result = call_tool(name, arguments)
        failed = bool(result.get("error"))
        return json.dumps(result, default=str, allow_nan=False, indent=2), failed
    except FileNotFoundError:
        return json.dumps({"error": "file_not_found"}), True
    except NotADirectoryError:
        return json.dumps({"error": "directory_not_found"}), True
    except Exception as exc:
        return json.dumps({"error": type(exc).__name__}), True
