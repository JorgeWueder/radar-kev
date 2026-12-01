# Datasets del Laboratorio de modelos

Pregunta: ¿qué CVE entrarán al catálogo CISA KEV en los 90 días siguientes a cada foto mensual?
Clasificación binaria. Estos datos no alimentan la detección ni el score de la aplicación.

## Archivos

| Dataset | Filas | Filas positivas | CVE positivos únicos | Fotos | Uso |
|---|---|---|---|---|---|
| `kev90_v3_embargo` | 484 200 | 901 | 424 | abr-2023 a ago-2026 | Experimentos `emb_*` (protocolo con embargo) |
| `kev90_v3b_sin_embargo` | 543 254 | 1 043 | 440 | abr-2023 a ago-2026 | Experimentos `leak_*`, solo para comparar |
| `kev90_v2` | 301 167 | 602 | 264 | ene-2025 a ago-2026 | Modelos entrenados desde la aplicación. Partición sin embargo: la validación está contaminada |

Cada dataset tiene `.csv.gz` (datos), `.profile.json` (validación y descripción de variables) y `.metadata.json`
(parámetros y procedencia de cada fuente: URL, fecha, SHA-256 y licencia). Las huellas de los datos están en
`SHA256SUMS.txt`.

Los resultados de los experimentos están en `articulo/protocolo/resultados/f4/` y la auditoría de la partición en
`articulo/protocolo/F1_auditoria.md`.

## Columnas

- Identificación: `snapshot` (fecha de la foto), `cve`.
- Etiqueta: `label` (1 si entra a KEV dentro de los 90 días posteriores a la foto), `kev_date`.
- `weight`: peso de la fila. Los negativos se muestrearon al 5 % (semilla 7), así que cada uno pesa 20.
- `split`: `desarrollo`, `validacion` o `prueba`, por orden temporal.
- Variables: `published`, `cvss_src`, `epss`, `percentile`, `epss_delta`, `epss_model`, `cvss`, `av`, `ac`, `pr`, `ui`,
  `cwe`, `cna`, `days_published`, `edb_exploits`, `cna_kev_prior`.

El detalle de la construcción está en `backend/app/ml/dataset.py`.

## Fuentes y condiciones

- **NIST NVD** (feeds CVE 2.0): datos públicos. Este producto usa datos del NVD pero no está respaldado ni certificado
  por el NVD.
- **EPSS** de FIRST (https://www.first.org/epss): uso libre citando la fuente.
- **CISA KEV**: catálogo público del gobierno de EE. UU.
- **Exploit-DB** (OffSec): repositorio bajo GPLv2. Solo se usan metadatos (CVE y fecha de alta) para derivar un conteo.

Los archivos originales no se incluyen; se descargan de las URL registradas en cada `.metadata.json`.

## Cómo leerlos

```python
import pandas as pd

df = pd.read_csv("datasets/kev90_v3_embargo.csv.gz", low_memory=False)
```
