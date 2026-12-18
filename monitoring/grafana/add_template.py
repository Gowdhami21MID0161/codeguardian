"""Add a dashboard template downloaded from https://grafana.com/grafana/dashboards to our Grafana.

    .\\.venv\\Scripts\\python.exe monitoring\\grafana\\add_template.py <downloaded.json>

A downloaded template has a data source *placeholder* (e.g. "${DS_THEMIS}" in __inputs) that the Grafana
Import screen asks you to fill in; left empty, the import fails ("missing dashboard input variable").
This script fills every placeholder with our Prometheus data source (uid "prometheus", provisioned in
provisioning/datasources/prometheus.yml), keeps the original under templates/, and writes the ready
dashboard to dashboards/, which Grafana loads automatically (folder "CodeGuardian AI") within ~30 s.
"""

from __future__ import annotations

import json
import re
import shutil
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
DATASOURCE = {"type": "prometheus", "uid": "prometheus"}


def _fill(node, placeholders: set[str]):
    """Replace "${DS_X}" data source references (string or {"uid": "${DS_X}"}) with our data source."""
    if isinstance(node, dict):
        out = {}
        for k, v in node.items():
            if k == "datasource" and (
                (isinstance(v, str) and v in placeholders)
                or (isinstance(v, dict) and v.get("uid") in placeholders)
            ):
                out[k] = dict(DATASOURCE)
            else:
                out[k] = _fill(v, placeholders)
        return out
    if isinstance(node, list):
        return [_fill(v, placeholders) for v in node]
    return node


def prepare(dashboard: dict, uid: str) -> dict:
    placeholders = {
        "${" + i["name"] + "}" for i in dashboard.get("__inputs", []) if i.get("type") == "datasource"
    }
    unknown = [i["name"] for i in dashboard.get("__inputs", []) if i.get("type") != "datasource"]
    if unknown:
        raise SystemExit(f"template needs non-data-source inputs {unknown}: import it in the Grafana UI")
    d = _fill(dashboard, placeholders)
    for k in ("__inputs", "__requires", "__elements", "id"):
        d.pop(k, None)
    d["uid"] = uid
    d["editable"] = True
    return d


def main(path: str) -> None:
    src = Path(path).resolve()
    dashboard = json.loads(src.read_text(encoding="utf-8-sig"))
    uid = re.sub(r"[^a-z0-9-]+", "-", dashboard.get("title", src.stem).lower()).strip("-")[:40]
    out = HERE / "dashboards" / f"{uid}.json"
    out.write_text(json.dumps(prepare(dashboard, uid), indent=2) + "\n", encoding="utf-8")
    (HERE / "templates").mkdir(exist_ok=True)
    kept = HERE / "templates" / src.name
    if src != kept:
        shutil.copyfile(src, kept)
    print(f"added '{dashboard.get('title')}' -> {out.relative_to(HERE.parents[1])}")
    print(f"original kept in {kept.relative_to(HERE.parents[1])}; Grafana loads it within ~30 s")


if __name__ == "__main__":
    if len(sys.argv) != 2:
        raise SystemExit(__doc__)
    main(sys.argv[1])
