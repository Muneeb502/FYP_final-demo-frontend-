import { Shield, FileCode, Search, CheckCircle, FileText } from "lucide-react";
import {
  Dialog,
  DialogContent,
} from "@/components/ui/dialog";
import type { ScanStep } from "@/lib/api";

interface ScanningModalProps {
  isOpen: boolean;
  fileName: string;
  currentStep: ScanStep;
  progress: number;
  message?: string;
}

const scanSteps = [
  { id: "uploading" as const, icon: FileCode, label: "Uploading APK to server..." },
  { id: "extracting" as const, icon: Search, label: "Extracting features..." },
  { id: "detecting" as const, icon: Shield, label: "Running ML detection..." },
  { id: "reporting" as const, icon: FileText, label: "Generating report..." },
];

// Map step to index for progress display
const stepToIndex: Record<ScanStep, number> = {
  uploading: 0,
  extracting: 1,
  detecting: 2,
  reporting: 3,
  complete: 4,
  saved: 4,
  error: -1,
};

export function ScanningModal({ isOpen, fileName, currentStep, progress, message }: ScanningModalProps) {
  const currentStepIndex = stepToIndex[currentStep] ?? 0;

  return (
    <Dialog open={isOpen}>
      <DialogContent className="sm:max-w-md bg-card border-border">
        <div className="flex flex-col items-center py-6">
          <div className="relative mb-6">
            <div className="w-20 h-20 rounded-full bg-primary/10 flex items-center justify-center">
              <Shield className="w-10 h-10 text-primary animate-pulse" />
            </div>
            <div className="absolute inset-0 w-20 h-20 rounded-full border-2 border-primary/30 border-t-primary animate-spin" />
          </div>

          <h3 className="text-lg font-semibold text-foreground mb-2">Scanning APK</h3>
          <p className="text-sm text-muted-foreground font-mono mb-6 truncate max-w-full px-4">
            {fileName}
          </p>

          <div className="w-full px-4 mb-6">
            <div className="h-2 bg-secondary rounded-full overflow-hidden">
              <div
                className="h-full scan-progress rounded-full transition-all duration-300"
                style={{ width: `${progress}%` }}
              />
            </div>
            <div className="flex justify-between mt-2">
              <p className="text-xs text-muted-foreground">{message || "Processing..."}</p>
              <p className="text-xs text-muted-foreground">{progress}%</p>
            </div>
          </div>

          <div className="w-full space-y-3 px-4">
            {scanSteps.map((step, index) => {
              const StepIcon = step.icon;
              const isActive = index === currentStepIndex;
              const isComplete = index < currentStepIndex;
              return (
                <div
                  key={step.id}
                  className={`flex items-center gap-3 p-3 rounded-lg transition-all ${
                    isActive ? "bg-primary/10" : isComplete ? "opacity-50" : "opacity-30"
                  }`}
                >
                  <StepIcon className={`w-4 h-4 ${isActive ? "text-primary" : "text-muted-foreground"}`} />
                  <span className={`text-sm ${isActive ? "text-foreground" : "text-muted-foreground"}`}>
                    {step.label}
                  </span>
                  {isComplete && <CheckCircle className="w-4 h-4 text-success ml-auto" />}
                </div>
              );
            })}
          </div>
        </div>
      </DialogContent>
    </Dialog>
  );
}
