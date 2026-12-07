# Responsabilidades

- Astra sólo orquesta el trabajo.
- Sol es el único agente autorizado para escribir en este espacio de trabajo.
- Luna sólo lee y revisa.
- Registra los avances en `CONTEXTO.md` sin incluir secretos.
- Consulta y actualiza el catálogo de [reglas de desarrollo](REGLAS_DESARROLLO.md) al modificar componentes, hooks o rutas.
- En este repositorio, cada tarea de trabajo debe dejar o actualizar un archivo de registro/plan en la raíz con las secciones `Objetivo` y `Archivos involucrados`, además de su estado y validación cuando corresponda. Usa `CONTEXTO.md` para avances generales y un `PLAN_*.md` para planes específicos; registra únicamente rutas y resultados no sensibles, nunca secretos, tokens, contraseñas ni material de llaves.

## Preferencia React del usuario

Tomar como guía el router de [TechNova](https://github.com/CamiloBytes/TechNova): `BrowserRouter` en `main.tsx`, un `AppRouter` en `src/routes/Router.tsx` con `<Routes>` y `<Route>` explícitos, y guards como componentes de ruta. El usuario prefiere este estilo para futuras tareas en React, aunque acepta que otras opciones pueden ser válidas. Evitar el operador `void` para descartar promesas en manejadores de componentes; esperar la operación y representar su estado.
