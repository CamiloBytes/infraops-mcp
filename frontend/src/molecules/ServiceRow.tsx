import { useState } from "react";
import type { ServiceInfo as Service, ServiceAction } from "@infraops/contracts";
import { Button, Select } from "../atoms";

export function ServiceRow({ service, onRequest, canRequest }: { service: Service; onRequest: (service: string, action: ServiceAction) => void; canRequest: boolean }) {
  const [action, setAction] = useState<ServiceAction>("restart");
  return (
    <div className="grid grid-cols-[minmax(0,1fr)_72px_122px] items-center gap-2.5 border-b border-line px-3.5 py-2.5 text-[12px] last:border-b-0">
      <strong className="break-words text-[11px] font-semibold text-ink">{service.name}</strong>
      <span className="lowercase text-muted">{service.state}</span>
      {canRequest
        ? <div className="flex items-center gap-1.5">
            <Select className="min-h-7 py-1 text-[11px]" value={action} onChange={(event) => setAction(event.target.value as ServiceAction)}>
              <option value="restart">Reiniciar</option>
              <option value="start">Iniciar</option>
              <option value="stop">Detener</option>
            </Select>
            <Button variant="mini" className="min-h-7" onClick={() => onRequest(service.name, action)}>Solicitar</Button>
          </div>
        : <span />}
    </div>
  );
}
