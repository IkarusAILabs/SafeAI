"""Repository-local Codex configuration support."""


def is_codex_config_file(path: str) -> bool:
    """Match the exact project config path at any depth, including scan root."""
    return ('/' + str(path).replace('\\', '/').lstrip('/')).endswith('/.codex/config.toml')
