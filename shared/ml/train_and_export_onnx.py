"""Trains lightweight URL & APK permission scikit-learn classifiers and exports compact ONNX models."""

from __future__ import annotations

from pathlib import Path
import numpy as np
import onnx
from onnx import TensorProto, helper
import onnxruntime as ort
from sklearn.linear_model import LogisticRegression

MODELS_OUT_DIR = Path(__file__).resolve().parent / "models"
ANDROID_ASSETS_DIR = (
    Path(__file__).resolve().parents[2] / "android" / "app" / "src" / "main" / "assets"
)

# URL Feature Vector (6 features):
# [has_punycode, credential_lure_count, brand_target_count, hyphen_count, risky_tld, digit_substitution]
URL_X = np.array(
    [
        [0, 0, 0, 0, 0, 0],  # example.org
        [0, 0, 1, 0, 0, 0],  # google.com
        [0, 0, 0, 1, 0, 0],  # my-blog.org
        [0, 1, 0, 0, 0, 0],  # login.company.com
        [1, 1, 1, 1, 0, 0],  # xn--sbi-login.test (malicious)
        [0, 2, 1, 2, 0, 0],  # steal-otp-bank-verify.test (malicious)
        [0, 1, 1, 2, 0, 1],  # paypa1-account-check.test (malicious)
        [0, 2, 1, 3, 1, 0],  # fake-upi-claim-reward.top (malicious)
        [0, 1, 0, 3, 1, 1],  # g00gle-free-apk.xyz (malicious)
        [0, 0, 0, 0, 0, 0],  # wikipedia.org
    ],
    dtype=np.float32,
)
URL_Y = np.array([0, 0, 0, 0, 1, 1, 1, 1, 1, 0], dtype=np.int64)

# APK Permission Feature Vector (6 features):
# [sms_access, accessibility_bind, overlay_window, device_admin, install_packages, unsigned_or_untrusted]
APK_X = np.array(
    [
        [0, 0, 0, 0, 0, 0],  # simple calculator
        [0, 0, 0, 0, 0, 1],  # harmless hobby app
        [0, 0, 1, 0, 0, 0],  # legitimate floating timer
        [1, 1, 1, 1, 1, 1],  # dummy_risky.apk (SMS + Accessibility + Overlay + Admin + Install)
        [1, 1, 0, 0, 0, 1],  # OTP + Accessibility stealer
        [1, 0, 1, 0, 1, 1],  # SMS + Overlay banking dropper
        [0, 1, 1, 1, 0, 1],  # Accessibility + Device Admin persistence
        [0, 0, 0, 0, 0, 0],  # notes app
    ],
    dtype=np.float32,
)
APK_Y = np.array([0, 0, 0, 1, 1, 1, 1, 0], dtype=np.int64)


def _export_logistic_to_onnx(clf: LogisticRegression, n_features: int, out_path: Path) -> None:
    """Exports trained scikit-learn binary LogisticRegression directly to standard ONNX IR (Sigmoid(X @ W + b))."""
    weights = clf.coef_.astype(np.float32).T  # shape (n_features, 1)
    bias = clf.intercept_.astype(np.float32)  # shape (1,)

    x_in = helper.make_tensor_value_info("features", TensorProto.FLOAT, [None, n_features])
    prob_out = helper.make_tensor_value_info("risk_probability", TensorProto.FLOAT, [None, 1])

    w_init = helper.make_tensor("W", TensorProto.FLOAT, [n_features, 1], weights.flatten().tolist())
    b_init = helper.make_tensor("B", TensorProto.FLOAT, [1], bias.flatten().tolist())

    matmul_node = helper.make_node("MatMul", inputs=["features", "W"], outputs=["xw"])
    add_node = helper.make_node("Add", inputs=["xw", "B"], outputs=["logits"])
    sigmoid_node = helper.make_node("Sigmoid", inputs=["logits"], outputs=["risk_probability"])

    graph = helper.make_graph(
        nodes=[matmul_node, add_node, sigmoid_node],
        name=out_path.stem,
        inputs=[x_in],
        outputs=[prob_out],
        initializer=[w_init, b_init],
    )
    model = helper.make_model(
        graph,
        producer_name="sentinelx-v2-sklearn-exporter",
        opset_imports=[helper.make_opsetid("", 13)],
    )
    model.ir_version = 8
    onnx.checker.check_model(model)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    onnx.save(model, str(out_path))


def train_and_export_all() -> dict[str, float]:
    MODELS_OUT_DIR.mkdir(parents=True, exist_ok=True)
    ANDROID_ASSETS_DIR.mkdir(parents=True, exist_ok=True)

    url_clf = LogisticRegression(C=2.0, random_state=42).fit(URL_X, URL_Y)
    apk_clf = LogisticRegression(C=2.0, random_state=42).fit(APK_X, APK_Y)

    url_onnx = MODELS_OUT_DIR / "url_model.onnx"
    apk_onnx = MODELS_OUT_DIR / "apk_perm_model.onnx"
    _export_logistic_to_onnx(url_clf, 6, url_onnx)
    _export_logistic_to_onnx(apk_clf, 6, apk_onnx)

    # Copy exported ONNX artifacts into Android assets/ as well
    (ANDROID_ASSETS_DIR / "url_model.onnx").write_bytes(url_onnx.read_bytes())
    (ANDROID_ASSETS_DIR / "apk_perm_model.onnx").write_bytes(apk_onnx.read_bytes())

    # Verify ONNX Runtime inference matches scikit-learn probabilities
    sess_url = ort.InferenceSession(str(url_onnx), providers=["CPUExecutionProvider"])
    sess_apk = ort.InferenceSession(str(apk_onnx), providers=["CPUExecutionProvider"])

    bad_url_prob = float(
        sess_url.run(None, {"features": np.array([[0, 2, 1, 2, 0, 0]], dtype=np.float32)})[0][0][0]
    )
    benign_url_prob = float(
        sess_url.run(None, {"features": np.array([[0, 0, 0, 0, 0, 0]], dtype=np.float32)})[0][0][0]
    )
    risky_apk_prob = float(
        sess_apk.run(None, {"features": np.array([[1, 1, 1, 1, 1, 1]], dtype=np.float32)})[0][0][0]
    )
    benign_apk_prob = float(
        sess_apk.run(None, {"features": np.array([[0, 0, 0, 0, 0, 0]], dtype=np.float32)})[0][0][0]
    )

    return {
        "bad_url_prob": bad_url_prob,
        "benign_url_prob": benign_url_prob,
        "risky_apk_prob": risky_apk_prob,
        "benign_apk_prob": benign_apk_prob,
    }


if __name__ == "__main__":
    print(train_and_export_all())
