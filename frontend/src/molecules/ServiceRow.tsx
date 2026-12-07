import { useState } from "react";
import type { ServiceInfo as Service, ServiceAction } from "@infraops/contracts";

export function ServiceRow({ service, onRequest, canRequest }: { service: Service; onRequest: (service: string, action: ServiceAction) => void; canRequest: boolean }) {
  const [action, setAction] = useState<ServiceAction>("restart");
  return <div className="service-row"><strong>{service.name}</strong><span>{service.state}</span>{canRequest ? <div className="row-actions"><select value={action} onChange={(event) => setAction(event.target.value as ServiceAction)}><option value="restart">Reiniciar</option><option value="start">Iniciar</option><option value="stop">Detener</option></select><button className="mini-button" onClick={() => onRequest(service.name, action)}>Solicitar</button></div> : <span />}</div>;
}
