"""Check portable config paths without touching the dongle or contacting LLM APIs."""
from pathlib import Path
from BSFuzz.project_paths import PROJECT_ROOT, load_project_config


def all_path_values(item, prefix=""):
    if isinstance(item, dict):
        for key, value in item.items():
            yield from all_path_values(value, prefix + "." + key)
    elif isinstance(item, list):
        for value in item:
            yield from all_path_values(value, prefix)
    elif isinstance(item, str) and item.startswith(str(PROJECT_ROOT)):
        yield prefix.lstrip("."), Path(item)


if __name__ == "__main__":
    print("Project root:", PROJECT_ROOT)
    failures = []
    for name in sorted((PROJECT_ROOT / "config").glob("*.json")):
        config = load_project_config(name)
        pairs = list(all_path_values(config))
        print(name.name, "-", len(pairs), "project path(s) resolved")
        for field, path in pairs:
            provider = (config.get("llm", {}) or {}).get("model_provider", "${model_provider}")
            concrete_path = Path(str(path).replace("${model_provider}", provider))
            if not concrete_path.exists():
                print("  MISSING/NOT GENERATED:", field, "->", concrete_path.relative_to(PROJECT_ROOT))
    from BSFuzz.srcs.Config_File.Esp32.config import device
    print("ESP32 config_file:", device["config_file"])
    print("Dongle port:", device["port_name"], "(machine-specific)")
    print("Target BLE address:", device["advertiser_address"], "(may rotate)")
    print("Path expansion complete. Missing files above may be optional/generated artifacts.")
