# Corrección de la estructura Git

## Objetivo

Conservar un único repositorio Git en la raíz del proyecto, con la rama principal `main` y el remoto que quedó configurado en el repositorio anidado.

## Archivos involucrados

- `.git/`
- `main/.git/`
- `.local/git-main-backup-20261206/`
- `.gitignore`
- `CONTEXTO.md`
- `PLAN_GIT.md`

## Estado

Implementado localmente. Se retiró `main/` y se guardó su configuración Git vacía en `.local/`. El repositorio raíz usa la rama `main` y el remoto `origin` existente. El primer commit local registra el proyecto.

## Validación

- El remoto no tenía ramas publicadas antes de la corrección.
- El índice incluye los archivos fuente y documentación previstos; `.env`, `.local/`, certificados, dependencias y compilados permanecen ignorados.
- `git diff --cached --check`, rama, remoto y estado final verificados al crear el commit.
