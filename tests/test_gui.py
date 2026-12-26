from abi.gui import INDEX_HTML


def test_gui_serves_updated_action_controls():
    assert 'id="mode"' in INDEX_HTML
    assert 'value="sanitize-log"' in INDEX_HTML
    assert 'id="dlSan"' in INDEX_HTML
    assert "Run sanitization" in INDEX_HTML
