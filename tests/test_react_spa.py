"""
tests/test_react_spa.py
Verification of React 18 + React Flow SPA integration with zero reliance on optional testclient libraries.
"""

import os
import sys
import pytest

project_root = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
if project_root not in sys.path:
    sys.path.insert(0, project_root)

from app import (
    APP_STATE,
    AttackRequest,
    serve_index,
    get_system_status,
    trigger_attack,
    static_dir,
)

@pytest.fixture(autouse=True)
def reset_state():
    APP_STATE.reset()
    yield
    APP_STATE.reset()

@pytest.mark.anyio
class TestReactSPAIntegration:
    async def test_react_spa_root_endpoint(self):
        """Verifies GET / returns compiled React 18 SPA HTML with all required contract strings."""
        res = await serve_index()
        assert res.status_code == 200
        html = res.body.decode("utf-8")

        # Verify contract strings
        assert "AegisOS" in html
        assert "Directed Temporal Provenance Graph" in html

        # Verify React mount root and compiled assets
        assert 'id="root"' in html
        assert 'src="./assets/' in html or 'src="/assets/' in html or 'assets/index-' in html

    async def test_react_spa_assets_on_disk(self):
        """Verifies that Vite bundled CSS and JS assets are compiled in static/assets."""
        assets_dir = os.path.join(static_dir, "assets")
        assert os.path.exists(assets_dir), "Assets directory must exist in static/"

        asset_files = os.listdir(assets_dir)
        js_files = [f for f in asset_files if f.endswith(".js")]
        css_files = [f for f in asset_files if f.endswith(".css")]

        assert len(js_files) >= 1, "Must contain at least 1 compiled React JS bundle"
        assert len(css_files) >= 1, "Must contain at least 1 compiled Tailwind CSS bundle"

        for f in js_files + css_files:
            file_path = os.path.join(assets_dir, f)
            assert os.path.getsize(file_path) > 1000, f"Bundle {f} must not be empty"

    async def test_javascript_mime_type_not_text_plain(self):
        """Regression test for Windows registry bug where .js files are served as text/plain."""
        import mimetypes
        js_type, _ = mimetypes.guess_type("index-BxrcHBF0.js")
        assert js_type in ("application/javascript", "text/javascript"), (
            f"Expected JavaScript MIME type for .js, got {js_type}"
        )

    async def test_system_status_and_dtpg_contract(self):
        """Verifies /api/status returns valid DTPG React Flow topology and WAR components across states."""
        # Initial IDLE State
        data = await get_system_status()
        assert "dtpg" in data
        assert "nodes" in data["dtpg"]
        assert "edges" in data["dtpg"]
        assert len(data["dtpg"]["nodes"]) == 4
        assert len(data["dtpg"]["edges"]) == 0  # No active attack edges during IDLE
        assert "war_components" in data
        assert data["blast_radius_index"] == 0.0

        # Post-Attack State
        attack_res = await trigger_attack(AttackRequest(user_name="compromised-dev", use_cli=False))
        assert attack_res["success"] is True

        attack_data = await get_system_status()
        assert len(attack_data["dtpg"]["nodes"]) == 4
        assert len(attack_data["dtpg"]["edges"]) == 3  # 3 attack propagation edges
        assert attack_data["blast_radius_index"] == 72.00
