ALTER TYPE "FileChangeOperation" ADD VALUE IF NOT EXISTS 'write_text_file';
ALTER TYPE "FileChangeOperation" ADD VALUE IF NOT EXISTS 'copy_path';
ALTER TYPE "FileChangeOperation" ADD VALUE IF NOT EXISTS 'move_path';
ALTER TYPE "FileChangeOperation" ADD VALUE IF NOT EXISTS 'delete_path';
