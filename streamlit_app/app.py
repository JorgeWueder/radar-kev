"""Laboratorio de modelos en Streamlit: ¿qué CVE entrarán a CISA KEV en los próximos 90 días?

Usa el mismo motor de Python que la aplicación (`backend/app/ml`) con los modelos del protocolo con embargo (dataset v3).
Es de consulta: no entrena (eso se hace con `app.ml.experiment`) y no alimenta la detección ni el score.

    streamlit run streamlit_app/app.py
"""

import json
import sys
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "backend"))

import altair as alt  # noqa: E402
import joblib  # noqa: E402
import pandas as pd  # noqa: E402
import streamlit as st  # noqa: E402

from app.ml import inference as inf  # noqa: E402

ART = ROOT / "streamlit_app" / "artifacts"
RESULTS = ROOT / "articulo" / "protocolo" / "resultados" / "f4"
DATASET = ROOT / "datasets" / "kev90_v3_embargo.csv.gz"
# Colores de DESIGN.md; las series se distinguen además por el trazo.
COLORS = ["#0071e3", "#ff791b", "#00d959", "#86868b", "#b64400", "#0066cc", "#6e6e73", "#cccccc"]
SPLITS = {"desarrollo": "Desarrollo", "validacion": "Validación", "prueba": "Prueba"}


@st.cache_data
def read_json(path: str) -> Any:
    return json.loads(Path(path).read_text(encoding="utf-8"))


@st.cache_resource
def load_model(key: str) -> dict[str, Any]:
    out: dict[str, Any] = joblib.load(ART / f"{key}.joblib")  # archivos propios del repositorio
    return out


@st.cache_resource(show_spinner="Cargando los CVE de validación y prueba")
def held_out() -> pd.DataFrame:
    """Solo validación y prueba (meses que el modelo no usó para ajustarse): ocupa menos memoria."""
    df = pd.read_csv(DATASET, dtype={"cve": str, "split": str})
    return df[df["split"] != "desarrollo"].reset_index(drop=True)


def table(rows: list[dict[str, Any]]) -> None:
    st.dataframe(pd.DataFrame(rows), hide_index=True, width="stretch")


def notes(lines: list[str]) -> None:
    for line in lines:
        st.markdown(f"- {line}")


def how(text: str) -> None:
    with st.expander("Cómo leerla"):
        st.write(text)


def num(v: float | None, digits: int = 4) -> str:
    return "—" if v is None else f"{v:.{digits}f}".replace(".", ",")


def pick_model(index: list[dict[str, Any]]) -> dict[str, Any]:
    labels = {m["label"]: m for m in index}
    return labels[st.selectbox("Modelo", list(labels))]


def bars(frame: pd.DataFrame, x: str, y: str, x_title: str) -> None:
    chart = alt.Chart(frame).mark_bar(color=COLORS[0]).encode(
        x=alt.X(f"{x}:Q", title=x_title), y=alt.Y(f"{y}:N", sort=None, title=None, axis=alt.Axis(labelLimit=260)))
    st.altair_chart(chart, width="stretch")


def lines(frame: pd.DataFrame, x: str, y: str, series: str, x_title: str, y_title: str) -> None:
    chart = alt.Chart(frame).mark_line().encode(
        x=alt.X(f"{x}:Q", title=x_title), y=alt.Y(f"{y}:Q", title=y_title),
        color=alt.Color(f"{series}:N", title=None, scale=alt.Scale(range=COLORS), legend=alt.Legend(orient="bottom", columns=2)),
        strokeDash=alt.StrokeDash(f"{series}:N", legend=None))
    st.altair_chart(chart, width="stretch")


# --------------------------------------------------------------------------------------------------------------- 1 · Datos
def page_data() -> None:
    st.header("Datos")
    p = read_json(str(ROOT / "datasets" / "kev90_v3_embargo.profile.json"))
    o = p["overview"]
    c = st.columns(4)
    c[0].metric("Filas", f"{o['rows']:,}".replace(",", " "))
    c[1].metric("CVE distintos", f"{o['cves']:,}".replace(",", " "))
    c[2].metric("Filas positivas", o["positives"])
    c[3].metric("Fotos mensuales", o["snapshots"])
    notes(p["interpretation"])

    st.subheader("Partición temporal")
    table([{"Partición": s["label"], "Desde": s["from"], "Hasta": s["to"], "Fotos": s["snapshots"], "Filas": s["rows"],
            "Positivos": s["positives"]} for s in p["splits"]])
    how(p["how_to_read"]["splits"])

    st.subheader("Validaciones")
    table([{"Control": c_["label"], "Estado": c_["status"], "Detalle": c_["detail"]} for c_ in p["checks"]])

    st.subheader("Variables numéricas")
    table([{"Variable": v["name"], "Descripción": v["description"], "Faltantes %": v["missing_pct"],
            "Mediana KEV": v["median_pos"], "Mediana resto": v["median_neg"], "Separa (AUC)": v["auc"]} for v in p["numeric"]])
    how(p["how_to_read"]["numeric"])

    st.subheader("Variables descartadas por fuga de información")
    table([{"Variable": e["name"], "Fuente": e["source"], "Motivo": e["reason"]} for e in p["excluded"]])

    st.subheader("Descargar")
    st.download_button("Dataset (CSV comprimido)", DATASET.read_bytes(), DATASET.name, "application/gzip")
    st.caption("Usa datos del NVD, pero no está respaldado ni certificado por el NVD. EPSS: FIRST (first.org/epss). "
               "KEV: CISA. Exploits: Exploit-DB.")


# ------------------------------------------------------------------------------------------------------- 2 · Entrenamiento
def page_training(index: list[dict[str, Any]]) -> None:
    st.header("Entrenamiento")
    st.write("Validación cruzada anidada **temporal con embargo** (4 pliegues externos, 2 internos) y búsqueda de "
             "hiperparámetros con Optuna. Los modelos ya están entrenados; aquí se muestran sus resultados registrados.")
    m = pick_model(index)
    doc = read_json(str(RESULTS / f"{m['key']}.json"))

    st.subheader("Hiperparámetros elegidos")
    table([{"Parámetro": k, "Valor": str(v)} for k, v in doc["best_params"].items()])

    st.subheader("Pliegues externos")
    table([{"Pliegue": f["fold"], "Validación": " a ".join(f["val"]), "PR-AUC": f["metrics"]["pr_auc"],
            "ROC-AUC": f["metrics"]["roc_auc"], "PR-AUC de EPSS": f["baselines"]["epss"]["pr_auc"]}
           for f in doc["folds"] if not f.get("skipped")])

    st.subheader("Promedio frente a los criterios sin entrenar")
    names = {"model": "Modelo", "epss": "EPSS", "cvss": "CVSS de la CNA"}
    table([{"Criterio": names[k], "PR-AUC": a["pr_auc"]["mean"], "Desv.": a["pr_auc"]["sd"], "ROC-AUC": a["roc_auc"]["mean"],
            "Cobertura 1 %": a["recall_1pct"]["mean"]} for k, a in doc["aggregate"].items() if k in names])

    st.subheader("Pruebas de Optuna del modelo final")
    trials = [t for t in doc["trials"] if t["fold"] == "Modelo final"]
    table([{"Prueba": t["trial"] + 1, "PR-AUC interna": t["value"], "Podada": "sí" if t.get("pruned") else "no",
            "Parámetros": json.dumps(t["params"])} for t in trials])
    st.caption(f"Tiempo total del experimento: {num(doc['seconds'] / 60, 1)} minutos.")


# ---------------------------------------------------------------------------------------------------------- 3 · Evaluación
def page_evaluation() -> None:
    st.header("Evaluación en meses nunca vistos")
    op = st.radio("Punto de operación: revisar el … del universo", [1, 5], horizontal=True, format_func=lambda v: f"{v} %")
    r = read_json(str(ART / f"evaluation_{op}.json"))
    notes(r["interpretation"])
    labels = {row["key"]: row["label"] for row in r["rows"]}

    st.subheader("Métricas en prueba")
    table([{"Criterio": row["label"], "PR-AUC": row["test"]["pr_auc"], "ROC-AUC": row["test"]["roc_auc"],
            "Cobertura 1 %": row["test"]["recall_1pct"], "Cobertura 5 %": row["test"]["recall_5pct"],
            "PR-AUC validación": row["validation"]["pr_auc"]} for row in r["rows"]])
    how(r["how_to_read"]["metrics"])

    st.subheader("Matriz de confusión")
    table([{"Criterio": labels[k], "Aciertos": c["raw"]["tp"], "Escapados": c["raw"]["fn"], "Marcados sin KEV": c["raw"]["fp"],
            "Cobertura": c["recall"], "Precisión": c["precision"], "Esfuerzo %": c["effort_pct"]}
           for k, c in r["confusion"].items()])
    how(r["how_to_read"]["confusion"])

    st.subheader("Curvas")
    chosen = st.multiselect("Criterios", list(labels), default=[r["best"], "epss", "cvss"], format_func=labels.get)
    if chosen:
        roc = pd.DataFrame([{**pt, "criterio": labels[k]} for k in chosen for pt in r["curves"][k]["roc"]])
        pr = pd.DataFrame([{**pt, "criterio": labels[k]} for k in chosen for pt in r["curves"][k]["pr"]])
        st.markdown("**ROC**")
        lines(roc, "fpr", "tpr", "criterio", "Falsos positivos", "Cobertura")
        st.markdown("**Precisión y cobertura**")
        lines(pr[pr["recall"] > 0.01], "recall", "precision", "criterio", "Cobertura", "Precisión")
    how(r["how_to_read"]["curves"])

    st.subheader(f"Diferencias del elegido ({labels[r['best']]}) frente al resto")
    table([{"Frente a": p["b_label"], "Δ PR-AUC": p["pr_auc"]["diff"], "IC 95 % PR": str(p["pr_auc"]["ci"]),
            "Δ ROC-AUC": p["roc_auc"]["diff"], "IC 95 % ROC": str(p["roc_auc"]["ci"]), "p ROC (Holm)": p["roc_auc"]["p_holm"]}
           for p in r["pairs"]])
    how(r["how_to_read"]["bootstrap"])


# ------------------------------------------------------------------------------------------------------ 4 · Explicabilidad
def page_explain(index: list[dict[str, Any]]) -> None:
    st.header("Explicabilidad")
    m = pick_model(index)
    e = read_json(str(ART / f"{m['key']}.explain.json"))
    notes(e["interpretation"])

    st.subheader("Importancia por permutación")
    groups = pd.DataFrame([x for x in e["importance"]["rows"] if x["kind"] == "grupo"])
    bars(groups, "mean", "name", "Caída del ROC-AUC")
    how(e["how_to_read"]["importance"])

    st.subheader("Dependencia parcial")
    feature = st.selectbox("Variable", [d["feature"] for d in e["pdp"]])
    points = pd.DataFrame(next(d["points"] for d in e["pdp"] if d["feature"] == feature)).assign(serie=feature)
    lines(points, "x", "y", "serie", feature, "Puntaje medio del modelo")
    how(e["how_to_read"]["pdp"])

    st.subheader("Casos concretos (oclusión)")
    kinds = {"aciertos": "Aciertos", "escapados": "KEV que se escaparon", "falsas_alarmas": "Falsas alarmas"}
    kind = st.radio("Tipo de caso", list(kinds), horizontal=True, format_func=kinds.get)
    cases = e["local"][kind]
    i = st.selectbox("Caso", range(len(cases)), format_func=lambda k: f"{cases[k]['cve']} · foto {cases[k]['snapshot']}")
    bars(pd.DataFrame(cases[i]["attributions"]), "delta", "group", "Cambio del puntaje al tapar el grupo")
    how(e["how_to_read"]["local"])
    if e["coefficients"]:
        st.subheader("Coeficientes")
        table(e["coefficients"])
        how(e["how_to_read"]["coef"])


# ---------------------------------------------------------------------------------------------------------- 5 · Inferencia
def show_prediction(bundle: dict[str, Any], row: pd.DataFrame, info: dict[str, Any], case: dict[str, Any] | None) -> None:
    cal = info["calibration"]
    res = inf.predict(bundle, row, cal, info["baseline"])
    band = next(b for b in info["bands"] if b["key"] == res["band"])
    c = st.columns(3)
    c[0].metric("Probabilidad calibrada", inf._pct(res["probability"]))
    c[1].metric("Severidad", band["label"])
    c[2].metric("Veces la tasa base", inf._x(res["lift"] or 0))
    notes(inf.reading(res, cal, info["horizon"], case))
    st.subheader("Cuánto multiplica cada grupo la probabilidad")
    table([{"Grupo": a["group"], "Factor": "no usado" if a["unused"] else f"×{inf._x(a['factor'] or 0)}",
            "Banda sin él": a["band_without"]} for a in res["attributions"]])
    how(info["how_to_read"]["attribution"])


def page_inference(index: list[dict[str, Any]]) -> None:
    st.header("Inferencia")
    m = pick_model(index)
    info = read_json(str(ART / f"{m['key']}.inference.json"))
    bundle = load_model(m["key"])
    mode = st.radio("Origen de los datos", ["Un CVE del dataset", "Valores a mano"], horizontal=True)

    if mode == "Un CVE del dataset":
        data = held_out()
        cve = st.text_input("CVE (de validación o prueba)", placeholder="CVE-2026-12345").strip().upper()
        if not cve:
            example = data[(data["split"] == "prueba") & (data["label"] == 1)]["cve"].drop_duplicates().head(3)
            st.caption("Ejemplos que entraron a KEV: " + ", ".join(example))
        else:
            found = data[data["cve"] == cve]
            if found.empty:
                st.warning("Ese CVE no está en las particiones de validación o prueba del dataset.")
            else:
                snapshot = st.selectbox("Foto", list(found["snapshot"])[::-1])
                row = found[found["snapshot"] == snapshot].iloc[[0]]
                r = row.iloc[0]
                kev = None if pd.isna(r["kev_date"]) else str(r["kev_date"])[:10]
                st.caption(f"Partición: {SPLITS[r['split']]}")
                case = {"split": r["split"], "label": int(r["label"]), "kev_date": kev,
                        "days_to_kev": (pd.Timestamp(kev) - pd.Timestamp(snapshot)).days if kev else None}
                show_prediction(bundle, row, info, case)
    else:
        options, base = info["options"], info["baseline"]
        values: dict[str, Any] = {}
        with st.form("manual"):
            cols = st.columns(2)
            for i, (name, rng) in enumerate(options["numeric"].items()):
                values[name] = cols[i % 2].number_input(name, value=float(base[name]), format="%.5f",
                                                        help=f"Rango habitual: {rng['p01']:g} a {rng['p99']:g}")
            for i, (name, cats) in enumerate(options["categorical"].items()):
                values[name] = cols[i % 2].selectbox(name, cats, index=cats.index(base[name]) if base[name] in cats else 0)
            sent = st.form_submit_button("Calcular", type="primary")
        if sent:
            show_prediction(bundle, inf.frame(values), info, None)
    how(info["how_to_read"]["probability"])

    st.subheader("Verificación de la calibración en prueba")
    notes(info["calibration"]["reading"])


def main() -> None:
    st.set_page_config(page_title="Radar KEV/EPSS · Laboratorio", layout="wide")
    index = read_json(str(ART / "models.json"))["models"]
    st.sidebar.title("Radar KEV/EPSS")
    st.sidebar.caption("¿Qué CVE entrarán a CISA KEV en los próximos 90 días?")
    page = st.sidebar.radio("Fase", ["Datos", "Entrenamiento", "Evaluación", "Explicabilidad", "Inferencia"])
    st.sidebar.info("Experimental. No decide la detección ni el score de la aplicación.")
    if page == "Datos":
        page_data()
    elif page == "Entrenamiento":
        page_training(index)
    elif page == "Evaluación":
        page_evaluation()
    elif page == "Explicabilidad":
        page_explain(index)
    else:
        page_inference(index)


main()
