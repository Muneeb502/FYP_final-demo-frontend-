import { Upload, FileWarning } from "lucide-react";
import { useState, useCallback } from "react";

interface UploadZoneProps {
  onFileSelect: (file: File) => void;
}

export function UploadZone({ onFileSelect }: UploadZoneProps) {
  const [isDragging, setIsDragging] = useState(false);

  const handleDragOver = useCallback((e: React.DragEvent) => {
    e.preventDefault();
    setIsDragging(true);
  }, []);

  const handleDragLeave = useCallback((e: React.DragEvent) => {
    e.preventDefault();
    setIsDragging(false);
  }, []);

  const handleDrop = useCallback((e: React.DragEvent) => {
    e.preventDefault();
    setIsDragging(false);
    const file = e.dataTransfer.files[0];
    if (file && file.name.endsWith('.apk')) {
      onFileSelect(file);
    }
  }, [onFileSelect]);

  const handleFileChange = useCallback((e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    if (file) {
      onFileSelect(file);
    }
  }, [onFileSelect]);

  return (
    <label
      className={`upload-zone rounded-xl p-12 flex flex-col items-center justify-center cursor-pointer transition-all ${
        isDragging ? "border-primary bg-primary/10 scale-[1.02]" : ""
      }`}
      onDragOver={handleDragOver}
      onDragLeave={handleDragLeave}
      onDrop={handleDrop}
    >
      <input
        type="file"
        accept=".apk"
        className="hidden"
        onChange={handleFileChange}
      />
      <div className={`p-4 rounded-full bg-secondary mb-4 transition-colors ${isDragging ? "bg-primary/20" : ""}`}>
        <Upload className={`w-8 h-8 transition-colors ${isDragging ? "text-primary" : "text-muted-foreground"}`} />
      </div>
      <p className="text-foreground font-semibold text-lg mb-2">
        Drop your APK file here
      </p>
      <p className="text-muted-foreground text-sm mb-4">
        or click to browse files
      </p>
      <div className="flex items-center gap-2 text-xs text-muted-foreground">
        <FileWarning className="w-4 h-4" />
        <span>Maximum file size: 100MB</span>
      </div>
    </label>
  );
}
