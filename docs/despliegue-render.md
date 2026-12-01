# Despliegue en Render (servicio y base de datos gratuitos)

Un solo servicio web (FastAPI sirve la API y la interfaz) más el PostgreSQL de Render.

## Qué cambia respecto a la instalación local

| Función | En local | En Render |
|---|---|---|
| Asistente y análisis con IA | Ollama | Desactivado (`LLM_PROVIDER=none`) |
| Flujo diario | n8n | GitHub Actions, y el botón «Ejecutar ahora» corre dentro de la app |
| Correo de alertas | Mailpit / SMTP | Sin configurar (las alertas quedan en la app) |
| Laboratorio: construir, entrenar, optimizar | Sí | Desactivado; los modelos se consultan en la app de Streamlit |

El servicio gratuito se duerme tras un rato sin visitas: la primera carga puede tardar alrededor de un minuto.

## 1. Crear el servicio (Render)

1. Entre en <https://render.com> con su cuenta.
2. **New → Blueprint**, elija el repositorio `radar-kev`. Render lee `render.yaml` y crea el servicio y la base de datos.
3. Confirme. No hay que escribir ninguna clave: Render genera las claves y conecta la base.
4. Espere a que termine la construcción. La dirección será `https://radar-kev-XXXX.onrender.com`.

Para entrar: `admin@radar.local` y el valor de `SEED_DEMO_PASSWORD`, que se ve en **Environment** del servicio.

**La base gratuita de Render caduca a los 30 días.** Para algo más duradero, use una base externa (por ejemplo Neon):
quite `databases` de `render.yaml` y escriba su cadena de conexión en `DATABASE_URL`.

## 2. Primer cruce y tarea diaria

1. En la app: **Ejecuciones → Ejecutar ahora**. Descarga KEV y EPSS reales y cruza el inventario de demostración.
2. En GitHub: **Settings → Secrets and variables → Actions**, cree:
   - `RADAR_URL`: la dirección de Render.
   - `RADAR_SERVICE_KEY`: cópiela de las variables del servicio en Render.
3. En **Actions → Cruce diario → Run workflow** puede probarla sin esperar a la hora programada.

GitHub puede retrasar las tareas programadas y las suspende en repositorios sin actividad durante mucho tiempo.

## Seguridad

- No escriba ninguna clave en el repositorio.
- Detrás del proxy de Render, el límite de intentos usa `X-Forwarded-For`, que un cliente puede alterar. El bloqueo de
  cuenta por intentos fallidos sigue funcionando.
- Los datos son de demostración. No cargue el inventario real de una organización en un plan gratuito.

## Problemas frecuentes

| Síntoma | Causa probable |
|---|---|
| El despliegue falla con «Configuración insegura» | Se borró o cambió una clave generada |
| No conecta con la base | La base gratuita caducó (30 días) |
| El servicio se reinicia al generar un reporte | Se agotó la memoria del plan gratuito |
