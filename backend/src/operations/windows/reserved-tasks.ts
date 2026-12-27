export const WINDOWS_POWER_TASK_PATH = "\\InfraOps\\";
export const WINDOWS_POWER_TASK_NAME = "PowerAction";

export function isReservedWindowsTask(taskPath: string, taskName: string): boolean {
  return taskPath.trim().toLowerCase() === WINDOWS_POWER_TASK_PATH.toLowerCase()
    && taskName.trim().toLowerCase() === WINDOWS_POWER_TASK_NAME.toLowerCase();
}
