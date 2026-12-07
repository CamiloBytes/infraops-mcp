# Reglas de desarrollo de InfraOps MCP

Consulta este catálogo antes de crear un componente, un hook o un contrato. Usa las responsabilidades de [AGENTS.md](AGENTS.md), los comandos de [README.md](README.md) y el estado de [CONTEXTO.md](CONTEXTO.md).

## Componentes React por nivel

[`CloudConnectionForm`](frontend/src/organisms/CloudConnectionForm.tsx) es el organismo de alta AWS/Azure. Reutiliza [`TextField`](frontend/src/molecules/TextField.tsx) para campos con etiqueta y ayuda. [`useCloudConnectionForm`](frontend/src/hooks/useCloudConnectionForm.ts) guarda y gestiona los estados del formulario. El cierre desmonta los campos de credenciales; el cambio de proveedor o autenticación limpia sus valores.

La integración de nube usa [`CloudDiscovery`](frontend/src/organisms/CloudDiscovery.tsx) para seleccionar perfiles y descubrir/importar, y [`CloudRequests`](frontend/src/organisms/CloudRequests.tsx) para aprobar y conciliar operaciones. [`CloudPage`](frontend/src/pages/CloudPage.tsx) compone la ruta `/nube` y reutiliza `PageHeading` y `QueryPage`. Sus secciones usan el panel visual compartido `cloud-panel`.

| Nivel | Componente y archivo | Cuándo usarlo | Páginas actuales |
| --- | --- | --- | --- |
| Átomo | [`Status`](frontend/src/atoms/Status.tsx) | Mostrar un estado de solicitud con su etiqueta y estilo consistentes. | Resumen y aprobaciones |
| Molécula | [`PageHeading`](frontend/src/molecules/Headings.tsx) | Encabezar una página del panel con título, descripción y acción opcional. | Inventario, detalle, aprobaciones, usuarios, auditoría y acceso MCP |
| Molécula | [`SectionHeading`](frontend/src/molecules/Headings.tsx) | Encabezar una sección con un enlace o botón opcional. | Resumen y acceso MCP |
| Molécula | [`EmptyState`](frontend/src/molecules/EmptyState.tsx) | Informar que falta contenido o que la página no está disponible, con una acción cuando corresponda. | Guard de sesión, resumen, inventario, detalle, aprobaciones, usuarios y ruta desconocida |
| Molécula | [`RequestError`](frontend/src/molecules/RequestError.tsx) | Mostrar un fallo de consulta o acceso; pasar un reintento para errores recuperables. | Resumen, detalle y páginas con consultas del panel |
| Molécula | [`QueryPage`](frontend/src/molecules/QueryPage.tsx) | Resolver carga, error con reintento y renderizado de los datos devueltos por el hook de la ruta. | Inventario, detalle, aprobaciones, usuarios, auditoría y acceso MCP |
| Molécula | [`ServiceRow`](frontend/src/molecules/ServiceRow.tsx) | Mostrar el estado de un servicio y ofrecer una solicitud de cambio cuando el usuario puede solicitarla. | Detalle de servidor |
| Organismo | [`ActivityList`](frontend/src/organisms/ActivityList.tsx) | Mostrar un conjunto de solicitudes recientes con el átomo `Status`. | Resumen |
| Organismo | [`ServerFormModal`](frontend/src/organisms/ServerFormModal.tsx) | Reutilizar el formulario de alta y edición con campos para SSH o WinRM y callbacks de guardado y cierre. | Resumen, inventario y detalle |
| Organismo | [`ServerTerminal`](frontend/src/organisms/ServerTerminal.tsx) | Presentar una sesión SSH interactiva con xterm.js, WebSocket y estados de conexión; desmontar el canal al cerrar o cambiar de servidor. Se carga bajo demanda. | Detalle de servidor |
| Organismo | [`RoleGuide`](frontend/src/organisms/UserPolicyTable.tsx) | Mostrar la guía de los cuatro roles en la gestión de usuarios. | Usuarios |
| Organismo | [`UserPolicyRow`](frontend/src/organisms/UserPolicyTable.tsx) | Mostrar o editar rol y alcance de un usuario. El componente recibe la identidad editora y delega el guardado al hook. | Usuarios |
| Plantilla | [`DashboardLayout`](frontend/src/templates/DashboardLayout.tsx) | Componer navegación, cabecera, perfil y área de contenido del panel autenticado. | Rutas privadas del panel |

## Páginas y composición de rutas

| Ruta | Componente y archivo | Responsabilidad |
| --- | --- | --- |
| `/login` | [`Login`](frontend/src/pages/Login.tsx), [`LoginRoute`](frontend/src/routes/session.tsx) | Mostrar proveedores disponibles. La ruta valida el retorno y gestiona el formulario con `useSession`. |
| `/` | [`OverviewPage`](frontend/src/pages/DashboardPages.tsx) | Resumir inventario, solicitudes pendientes y operaciones; presentar tendencia semanal y distribución con PrimeReact Chart, e inventario ordenable y paginado con PrimeReact DataTable, siempre con los datos permitidos. |
| `/servidores` | [`ServersPage`](frontend/src/pages/DashboardPages.tsx) | Mostrar inventario con apertura de detalle y alta según permiso y alcance. |
| `/servidores/:id` | [`ServerDetailsPage`](frontend/src/pages/ServerDetailsPage.tsx) | Mostrar conexión, salud y servicios en paneles separados del host activo, con estados y reintentos independientes; ofrecer la terminal SSH tras confirmar conexión y permiso. |
| `/aprobaciones` | [`ActionsPage`](frontend/src/pages/DashboardPages.tsx) | Mostrar solicitudes y delegar sus decisiones al hook de aprobaciones. |
| `/usuarios` | [`UsersPage`](frontend/src/pages/DashboardPages.tsx) | Componer la guía de roles y la tabla de políticas. |
| `/auditoria` | [`AuditPage`](frontend/src/pages/DashboardPages.tsx) | Mostrar los eventos devueltos por la consulta de auditoría. |
| `/acceso-mcp` | [`AccessPage`](frontend/src/pages/DashboardPages.tsx) | Presentar el endpoint MCP, sus herramientas y los controles de tokens personales. |

[`AppRouter`](frontend/src/routes/Router.tsx) declara el árbol de `<Routes>` y `<Route>` de React Router DOM y los metadatos del menú; [`main`](frontend/src/main.tsx) monta `BrowserRouter`. [`SessionGate` y `RequireSession`](frontend/src/routes/session.tsx) resuelven la sesión y el retorno. [`Dashboard`](frontend/src/pages/Dashboard.tsx) aplica el permiso de la ruta y aloja su `Outlet`. Los [componentes de ruta](frontend/src/routes/panel.tsx) montan los hooks que necesitan. `InventoryLayout` comparte el inventario entre lista y detalle, y `ServerRoute` obtiene el ID con `useParams`. Mantén las mutaciones en los hooks que corresponden a cada función.

## Hooks, APIs y contratos reutilizables

Reutiliza [`useCloudInventory`](frontend/src/hooks/useCloudInventory.ts) para inventario y solicitudes de instancia, y [`useCloudApprovals`](frontend/src/hooks/useCloudApprovals.ts) para decisiones y conciliación. En el backend, [`CloudService`](backend/src/services/cloud-service.ts) aplica permisos y alcance, [`CloudRepository`](backend/src/interfaces/cloud-repository.ts) define persistencia y [`CloudInventoryProvider`](backend/src/interfaces/cloud-provider.ts) define los adaptadores AWS y Azure. Los conectores SSH/WinRM siguen a cargo de las operaciones del sistema operativo. Una respuesta de aceptación del proveedor conserva estado `submitted` hasta la conciliación. Usa el índice único parcial y la transición atómica de Prisma para impedir solicitudes activas o ejecuciones duplicadas.

| Recurso | Cuándo usarlo |
| --- | --- |
| [`useSession`](frontend/src/hooks/useSession.ts) | Comprobar, iniciar, cerrar y volver a cargar la sesión humana. Mantén diferenciados los estados de sesión ausente, acceso denegado e indisponibilidad. |
| [Esquemas Zod](frontend/src/validation.ts) | Validar ingreso, registro de servidores y conexiones cloud antes de enviar; conservar la validación de autoridad del backend. El ingreso local usa React Hook Form y `zodResolver`. |
| [`useQuery`](frontend/src/hooks/useQuery.ts) y [`useRevision`](frontend/src/hooks/useRevision.ts) | Cargar datos GraphQL en función de la ruta, el permiso, el host y una revisión de recarga. `useQuery` cancela al cambiar esas dependencias. `SessionFeedback` define los callbacks compartidos para el estado de sesión y los avisos. |
| [`useInventory`](frontend/src/hooks/useInventory.ts) | Consultar inventario y gestionar el formulario, el guardado y la eliminación de servidores. |
| [`useApprovals`](frontend/src/hooks/useApprovals.ts) | Consultar solicitudes, pedir cambios de servicio y enviar decisiones. |
| [`useUserPolicies`](frontend/src/hooks/useUserPolicies.ts) | Consultar usuarios, guardar sus políticas y recargar la sesión si cambió la política propia. |
| [`useMcpAccess`](frontend/src/hooks/useMcpAccess.ts) | Consultar, emitir y revocar tokens; gestionar su revelación durante la visita a la página MCP. |
| [`request`, `gql` y `ApiError`](frontend/src/api.ts) | Usar `request` para autenticación REST y `gql` para GraphQL. Los dos aceptan cancelación y conservan códigos de error para los estados del panel. |
| [`can` del frontend](frontend/src/permissions.ts) y [autorización del backend](backend/src/services/authorization-service.ts) | Usar los permisos compartidos para mostrar controles y hacer cumplir permisos y alcance en el backend. |
| [Contratos públicos](contracts/src/index.ts) | Reutilizar `PublicUser`, `PublicServer`, `ActionRequest`, `HealthSnapshot`, `ServiceInfo`, `ConnectionCheck`, `ApiToken` y `AuditEvent`. Usar `hasPermission` para los permisos por rol y `safeReturnPath` para el destino tras iniciar sesión. |
| [Esquema GraphQL](backend/src/graphql/schema.ts) y [controlador GraphQL](backend/src/controllers/graphql-controller.ts) | Consultar los campos y códigos existentes. Extender el esquema, el controlador y los contratos públicos juntos cuando cambie una respuesta que consume el panel. |
| [`InfrastructureService`](backend/src/services/infrastructure-service.ts), [`InfrastructureRepository`](backend/src/interfaces/infrastructure-repository.ts) y [`ServerConnector`](backend/src/interfaces/server-connector.ts) | Reutilizar las operaciones de infraestructura, el acceso a persistencia y la interfaz a conectores. Las credenciales y los registros internos se definen en el [dominio del backend](backend/src/types/domain.ts). |

## Responsabilidad y controles

- Las conexiones creadas por formulario usan [`CloudConnectionService`](backend/src/services/cloud-connection-service.ts) y [`CloudConnectionRepository`](backend/src/interfaces/cloud-connection-repository.ts). El servicio valida los campos y cifra el perfil; Prisma guarda el texto cifrado y la auditoría en una transacción. El proveedor se reconstruye cuando se necesita. Mantén los secretos fuera de los DTO de respuesta, logs y auditoría. La mutación `createCloudConnection` requiere sesión humana, `cloud:configure`, descubrimiento y alcance general.

- Mantén cada función a cargo de una tarea. Las páginas componen, los componentes de presentación reciben datos y callbacks, los hooks coordinan consultas y mutaciones, y los servicios aplican la política.
- Comprueba permiso y alcance del servidor antes de leer credenciales o abrir una conexión. `null` representa todos los servidores y `[]` representa ninguno. El backend decide sobre acceso y aprobación, incluida la comprobación de que la persona sea distinta de quien solicitó el cambio.
- La terminal interactiva usa [`attachTerminalGateway`](backend/src/controllers/terminal-controller.ts) con la sesión humana, origen exacto y permiso `servers:terminal`; [`InfrastructureService.openTerminal`](backend/src/services/infrastructure-service.ts) vuelve a exigir rol Root/Admin, lectura, conexión y alcance antes de descifrar credenciales. [`SshConnector.openTerminal`](backend/src/connectors/ssh-connector.ts) conserva la verificación de huella SSH. Limita tamaño de mensajes, sesiones concurrentes y duración; audita apertura, cierre y denegación sin registrar entrada ni salida. No expongas este canal mediante GraphQL ni tokens MCP.
- Usa la sesión humana para GraphQL y el token personal para MCP. Mantén las credenciales y el material de autenticación fuera del catálogo, las respuestas de error y los registros de auditoría.
- Declara las migraciones y el seed en la configuración de Prisma. Ejecuta el seed de cuentas locales de forma explícita y conserva las políticas ya guardadas al rotar su contraseña.
- Cancela consultas al salir de la página o cambiar de host. Descarta los resultados anteriores al cambiar de servidor o actualizar su configuración. Prueba salud, servicios y conexión con permisos y estados independientes.
- Cuando crees, muevas o retires un componente o hook, comprueba sus usos y actualiza la fila, el enlace relativo, el nivel y las páginas que lo consumen. Si una ruta cambia, revisa React Router, el destino de retorno, el fallback del backend y las pruebas. Si tocas un archivo de ruta durante mantenimiento, conserva un único salto de línea final y valida el índice con `git diff --cached --check`.
- Para las gráficas y tablas interactivas del panel, usa `Chart` (`primereact/chart`) con `chart.js` y `DataTable`/`Column` (`primereact/datatable`, `primereact/column`), además de PrimeIcons para sus controles. Construye los indicadores desde las respuestas autorizadas de los hooks existentes; evita inventar series históricas cuando la API no las proporciona.
- Tailwind CSS se integra con Vite y se usa para composición y espaciado. Conserva CSS específico solo cuando el componente o PrimeReact lo necesiten. En acciones asíncronas de componentes, espera la promesa y refleja el estado de ejecución para impedir envíos duplicados.
- [`visual-refresh.css`](frontend/src/visual-refresh.css) concentra los ajustes visuales compartidos del panel: tipografía, cuadrículas, superficies, tablas, estados y diseño responsive. Para diálogos nativos, mantén `dialog.modal[open]` centrado con tamaño limitado; el encabezado y las acciones permanecen visibles mientras se desplaza el contenido. Si cambia un componente visual, revisa escritorio y móvil para evitar reglas superpuestas con `styles.css` y Tailwind.
- En el resumen, separa visualmente el título de tarjeta, la descripción, la cifra y la leyenda. La gráfica de distribución de PrimeReact conserva un contenedor cuadrado con tamaño explícito; su leyenda permanece fuera del área de Chart.js para evitar superposiciones en distintos anchos.

Desde Bash en Linux, usa `pnpm install --frozen-lockfile`, `pnpm db:validate` y `pnpm test` siguiendo el [README](README.md). Registra los resultados efectivos y las verificaciones pendientes en [CONTEXTO.md](CONTEXTO.md).
