"""Read trusted package assets without relying on the current directory."""
from __future__ import annotations

from functools import lru_cache
from importlib.resources import files


@lru_cache(maxsize=2)
def dashboard_assets(*, live: bool = False) -> tuple[str, str]:
    """Return the static CSS and JavaScript embedded into an offline report.

    ``importlib.resources`` also supports a package installed from a wheel or
    imported from an archive; no adjacent checkout or external files are needed.
    """
    assets = files(__package__).joinpath("assets")
    def bundle(extension: str, *names: str) -> str:
        return "\n".join(assets.joinpath(f"{name}.{extension}").read_text(encoding="utf-8")
                         for name in names)

    live_assets = ("intake",) if live else ()
    return (bundle("css", "report", "map", "graph", "topology", "capture", "case-notebook", "case-views", *live_assets),
            bundle("js", "report", "graph-model", "graph-view", *live_assets, "case-notebook",
                   "host-view", "timeline", "topology", "map", "capture"))
