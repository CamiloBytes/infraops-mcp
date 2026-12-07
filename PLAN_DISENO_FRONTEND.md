# Rediseño visual del frontend

## Objetivo

Corregir la ubicación y lectura de los modales y elevar la calidad visual de cada vista del panel según las capturas del usuario.

## Archivos involucrados

- `frontend/src/visual-refresh.css`
- `frontend/src/main.tsx`
- `frontend/src/pages/DashboardPages.tsx`
- `frontend/src/pages/ServerDetailsPage.tsx`
- `frontend/src/pages/CloudPage.tsx`
- `frontend/src/organisms/CloudDiscovery.tsx`
- `frontend/src/organisms/CloudRequests.tsx`
- `REGLAS_DESARROLLO.md`
- `CONTEXTO.md`

## Estado

Implementado. Los diálogos nativos se centran y tienen altura limitada con encabezado y acciones persistentes. El tablero, las tarjetas de inventario, el detalle, las secciones cloud, los roles, las tablas y el acceso MCP comparten una escala de diseño más legible.

## Validación

- `corepack pnpm --filter @infraops/frontend run build`: correcto.
- Vista en navegador con datos simulados: comprobados el resumen, el modal de servidor centrado, el detalle, nube, usuarios, auditoría y acceso MCP. No se modificaron datos reales.
- Vite informó el aviso de tamaño del bundle principal superior a 500 kB.
