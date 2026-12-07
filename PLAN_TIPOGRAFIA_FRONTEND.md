# Jerarquía tipográfica y gráfico de actividad

## Objetivo

Diferenciar títulos, descripciones, etiquetas y cifras del panel y evitar que el gráfico de distribución se superponga con su leyenda.

## Archivos involucrados

- `frontend/src/visual-refresh.css`
- `REGLAS_DESARROLLO.md`
- `CONTEXTO.md`

## Estado

Implementado. Se usa la familia variable Inter ya incluida por el tema de PrimeReact, una escala de pesos y tamaños para cada nivel de texto y un área de tamaño fijo para el gráfico circular con leyenda separada.

## Validación

- `corepack pnpm --filter @infraops/frontend run build`: correcto.
- Revisión visual en navegador con datos simulados a 1265 y 1920 px: cifra, anillo y leyenda quedan separados; títulos y descripciones muestran jerarquía clara.
- Vite mantiene el aviso de paquete principal superior a 500 kB.
