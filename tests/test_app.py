from pathlib import Path

from streamlit.testing.v1 import AppTest

APP = Path(__file__).resolve().parents[1] / "app.py"


def test_demo_loads_metrics_and_analysis():
    app = AppTest.from_file(str(APP), default_timeout=60).run()
    assert not app.exception
    assert len(app.metric) == 4
    assert int(app.metric[0].value.replace(",", "")) > 1000
    assert app.session_state["analysis"].manifest["provenance"] == "synthetic"


def test_detector_switch_uses_the_same_fitted_experiment():
    app = AppTest.from_file(str(APP), default_timeout=60).run()
    previous = app.session_state["analysis"].manifest
    app.selectbox(key="method").select("isolation").run()
    assert not app.exception
    assert "Isolation Forest" in app.metric[3].label
    assert app.session_state["analysis"].manifest == previous


def test_upload_mode_hides_the_previous_example_results():
    app = AppTest.from_file(str(APP), default_timeout=60).run()
    app.radio(key="input_source").set_value("Upload flow log").run()
    assert not app.exception
    assert len(app.metric) == 0
    assert any("Upload" in item.value for item in app.info)


def test_changed_budget_is_applied_on_submit():
    app = AppTest.from_file(str(APP), default_timeout=60).run()
    app.slider(key="target_fpr").set_value(10)
    app.button(key="run_analysis").click().run()
    assert not app.exception
    assert app.session_state["analysis"].manifest["detector"]["config"]["target_fpr"] == 0.1
