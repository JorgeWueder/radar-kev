# Laboratorio de modelos en Streamlit

Consulta de los modelos del protocolo con embargo (dataset `datasets/kev90_v3_embargo.csv.gz`): datos, entrenamiento,
evaluación, explicabilidad e inferencia. Usa el motor de `backend/app/ml`. No entrena ni alimenta la detección.

## Ejecutar (Python 3.12, desde la raíz del repositorio)

```
pip install -r streamlit_app/requirements.txt
streamlit run streamlit_app/app.py
```

En Streamlit Community Cloud: repositorio, rama `main`, archivo `streamlit_app/app.py` y Python 3.12.

## Regenerar `artifacts/`

```
docker compose run --rm --no-deps -v "${PWD}:/repo" -w /repo -e PYTHONPATH=/repo/backend backend python streamlit_app/build_artifacts.py
```

El script reajusta cada modelo con los hiperparámetros del experimento y se detiene si las métricas de validación y
prueba no coinciden con las registradas en `articulo/protocolo/resultados/f4/`.
Los modelos `.joblib` solo se deben cargar desde este repositorio y con las versiones fijadas en `requirements.txt`.
