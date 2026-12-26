export function renderWizardPage(): string {
  return `<!doctype html>
<html lang="es">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>Instalación de InfraOps</title>
  <style>
    :root { color-scheme: dark; }
    * { box-sizing: border-box; }
    body {
      margin: 0;
      min-height: 100vh;
      display: grid;
      place-items: center;
      font-family: system-ui, -apple-system, "Segoe UI", Roboto, sans-serif;
      background: radial-gradient(1200px 600px at 80% -10%, rgba(45, 212, 191, 0.14), transparent), #0d2130;
      color: #e6f1f5;
      padding: 24px;
    }
    main { width: min(560px, 100%); }
    .card {
      background: rgba(16, 38, 50, 0.72);
      border: 1px solid rgba(148, 196, 209, 0.18);
      border-radius: 16px;
      padding: 28px;
      backdrop-filter: blur(8px);
      box-shadow: 0 30px 80px rgba(7, 24, 33, 0.45);
    }
    h1 { margin: 0 0 4px; font-size: 26px; letter-spacing: -0.02em; }
    .subtitle { margin: 0 0 20px; color: #9ab6c2; font-size: 14px; }
    fieldset { border: 1px solid rgba(148, 196, 209, 0.16); border-radius: 12px; margin: 0 0 16px; padding: 14px 16px; }
    legend { font-size: 12px; font-weight: 700; text-transform: uppercase; letter-spacing: 0.08em; color: #2dd4bf; padding: 0 6px; }
    label { display: block; font-size: 14px; margin: 8px 0 4px; color: #cfe4ea; }
    .radio { display: flex; align-items: center; gap: 8px; margin: 6px 0; cursor: pointer; }
    input[type="text"], input[type="email"], input[type="password"] {
      width: 100%;
      padding: 10px 12px;
      border-radius: 10px;
      border: 1px solid rgba(148, 196, 209, 0.24);
      background: rgba(8, 25, 34, 0.6);
      color: #e6f1f5;
      font-size: 14px;
    }
    input:focus { outline: none; border-color: #2dd4bf; }
    small { display: block; color: #7f9aa6; font-size: 12px; margin-top: 4px; }
    button {
      width: 100%;
      padding: 12px;
      border: 0;
      border-radius: 12px;
      background: #14b8a6;
      color: #04211d;
      font-weight: 700;
      font-size: 15px;
      cursor: pointer;
    }
    button:hover { background: #2dd4bf; }
    button:disabled { opacity: 0.6; cursor: default; }
    .error { color: #fca5a5; font-size: 14px; min-height: 20px; margin: 12px 0 0; }
    .done { text-align: center; }
    .done h2 { color: #2dd4bf; }
    [hidden] { display: none !important; }
  </style>
</head>
<body>
  <main>
    <div class="card">
      <h1>Instalación de InfraOps</h1>
      <p class="subtitle">Configura tu instalación. No necesitas conocimientos de servidores.</p>

      <form id="setup-form">
        <fieldset>
          <legend>Tipo de instalación</legend>
          <label class="radio"><input type="radio" name="deployment" value="native" checked /> Sin Docker (recomendado)</label>
          <label class="radio"><input type="radio" name="deployment" value="docker" /> Con Docker</label>
        </fieldset>

        <fieldset>
          <legend>Base de datos</legend>
          <label class="radio"><input type="radio" name="database" value="local" checked /> En este equipo</label>
          <label class="radio"><input type="radio" name="database" value="external" /> Conexión externa</label>
          <div id="external-block" hidden>
            <label for="databaseUrl">URL de conexión</label>
            <input id="databaseUrl" name="databaseUrl" type="text" placeholder="postgresql://usuario:clave@host:5432/infraops" />
          </div>
        </fieldset>

        <fieldset>
          <legend>Dirección de acceso</legend>
          <label for="publicUrl">URL pública</label>
          <input id="publicUrl" name="publicUrl" type="text" placeholder="http://localhost:3000 o https://192.168.1.10:3000" />
          <small>Puedes usar HTTP solo si accedes desde esta misma máquina. Si vas a entrar desde otro equipo, usa HTTPS con la IP o dominio de este servidor.</small>
        </fieldset>

        <fieldset>
          <legend>Administrador inicial</legend>
          <label for="adminEmail">Correo</label>
          <input id="adminEmail" name="adminEmail" type="email" placeholder="admin@ejemplo.com" />
          <label for="adminPassword">Contraseña</label>
          <input id="adminPassword" name="adminPassword" type="password" minlength="8" placeholder="Mínimo 8 caracteres" />
        </fieldset>

        <button type="submit" id="submit">Instalar</button>
        <p class="error" id="error" role="alert"></p>
      </form>

      <div class="done" id="done" hidden>
        <h2>Instalación lista</h2>
        <p>La configuración se guardó. Reinicia la aplicación para completar la instalación.</p>
      </div>
    </div>
  </main>

  <script>
    var form = document.getElementById("setup-form");
    var externalBlock = document.getElementById("external-block");
    var error = document.getElementById("error");
    var done = document.getElementById("done");
    var submit = document.getElementById("submit");

    function toggleExternal() {
      var selected = form.querySelector('input[name="database"]:checked').value;
      externalBlock.hidden = selected !== "external";
    }
    form.querySelectorAll('input[name="database"]').forEach(function (radio) {
      radio.addEventListener("change", toggleExternal);
    });

    form.addEventListener("submit", function (event) {
      event.preventDefault();
      error.textContent = "";
      submit.disabled = true;

      var payload = {
        deployment: form.querySelector('input[name="deployment"]:checked').value,
        database: form.querySelector('input[name="database"]:checked').value,
        databaseUrl: document.getElementById("databaseUrl").value || undefined,
        publicUrl: document.getElementById("publicUrl").value,
        adminEmail: document.getElementById("adminEmail").value,
        adminPassword: document.getElementById("adminPassword").value
      };

      fetch("/api/setup", {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify(payload)
      })
        .then(function (response) {
          return response.json().catch(function () { return {}; }).then(function (data) {
            return { ok: response.ok, data: data };
          });
        })
        .then(function (result) {
          if (!result.ok) {
            error.textContent = result.data.error || "No se pudo completar la instalación.";
            submit.disabled = false;
            return;
          }
          form.hidden = true;
          done.hidden = false;
        })
        .catch(function () {
          error.textContent = "No se pudo completar la instalación.";
          submit.disabled = false;
        });
    });
  </script>
</body>
</html>`;
}
