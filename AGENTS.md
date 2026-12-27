# Responsabilidades

- Astra sólo orquesta el trabajo.
- Sol es el único agente autorizado para escribir en este espacio de trabajo.
- Luna sólo lee y revisa.
- Registra los avances en [docs/registros/CONTEXTO.md](docs/registros/CONTEXTO.md) sin incluir secretos.
- Consulta y actualiza el catálogo de [reglas de desarrollo](docs/reglas/REGLAS_DESARROLLO.md) al modificar componentes, hooks o rutas.
- Antes de modificar código, lee la skill de buenas prácticas que corresponda al paquete: `nodejs-backend-patterns` para backend y `vercel-react-best-practices` para frontend.
- Toda la documentación vive en `docs/` con subcarpetas: `planes/` (`PLAN_*.md`), `guias/` (guías y manuales), `reglas/` (catálogos y reglas) y `registros/` (bitácora de avances). Sólo `README.md` y `AGENTS.md` permanecen en la raíz.
- En este repositorio, cada tarea de trabajo debe dejar o actualizar un archivo de registro/plan con las secciones `Objetivo` y `Archivos involucrados`, además de su estado y validación cuando corresponda. Usa `docs/registros/CONTEXTO.md` para avances generales y un `docs/planes/PLAN_*.md` para planes específicos; registra únicamente rutas y resultados no sensibles, nunca secretos, tokens, contraseñas ni material de llaves.
- Al iniciar o cambiar de plan principal (`docs/planes/PLAN_MAESTRO_*.md` o el plan vigente), crea o cambia a una única rama Git para ese plan antes de escribir código (por ejemplo `feature/cobertura-empresarial`). Los subplanes o archivos derivados del mismo plan se trabajan en esa misma rama; no crees una rama por cada subplan o archivo. Si la rama no existe, créala desde la rama actual y registra la rama usada en `docs/registros/CONTEXTO.md`.

## Preferencia React del usuario

Tomar como guía el router de [TechNova](https://github.com/CamiloBytes/TechNova): `BrowserRouter` en `main.tsx`, un `AppRouter` en `src/routes/Router.tsx` con `<Routes>` y `<Route>` explícitos, y guards como componentes de ruta. El usuario prefiere este estilo para futuras tareas en React, aunque acepta que otras opciones pueden ser válidas. Evitar el operador `void` para descartar promesas en manejadores de componentes; esperar la operación y representar su estado.
