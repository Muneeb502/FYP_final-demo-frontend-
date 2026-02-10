import { X, Copy, Check, ShieldCheck, ShieldAlert } from "lucide-react";
import {
  Dialog,
  DialogContent,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import { Button } from "@/components/ui/button";
import { useState } from "react";
import type { ScanResult } from "@/lib/api";

interface ScanDetailsModalProps {
  isOpen: boolean;
  onClose: () => void;
  scan: ScanResult | null;
}

export function ScanDetailsModal({ isOpen, onClose, scan }: ScanDetailsModalProps) {
  const [copied, setCopied] = useState(false);

  if (!scan) return null;

  const handleCopyJson = () => {
    navigator.clipboard.writeText(JSON.stringify(scan, null, 2));
    setCopied(true);
    setTimeout(() => setCopied(false), 2000);
  };

  const isAdware = scan.status === "adware";

  return (
    <Dialog open={isOpen} onOpenChange={onClose}>
      <DialogContent className="sm:max-w-2xl max-h-[80vh] overflow-hidden flex flex-col bg-card border-border">
        <DialogHeader className="flex-shrink-0">
          <div className="flex items-center justify-between">
            <div className="flex items-center gap-3">
              {isAdware ? (
                <div className="w-10 h-10 rounded-full bg-destructive/10 flex items-center justify-center">
                  <ShieldAlert className="w-5 h-5 text-destructive" />
                </div>
              ) : (
                <div className="w-10 h-10 rounded-full bg-success/10 flex items-center justify-center">
                  <ShieldCheck className="w-5 h-5 text-success" />
                </div>
              )}
              <div>
                <DialogTitle className="text-lg font-semibold">
                  {scan.fileName}
                </DialogTitle>
                <p className="text-sm text-muted-foreground">
                  {scan.packageName} • {scan.scanDate}
                </p>
              </div>
            </div>
          </div>
        </DialogHeader>

        <div className="flex-1 overflow-auto mt-4">
          {/* Status Badge */}
          <div className="mb-4">
            <span
              className={`inline-flex items-center px-3 py-1 rounded-full text-sm font-medium ${
                isAdware
                  ? "bg-destructive/10 text-destructive"
                  : "bg-success/10 text-success"
              }`}
            >
              {isAdware ? "🚨 ADWARE DETECTED" : "✅ CLEAN"}
            </span>
          </div>

          {/* Summary Cards */}
          <div className="grid grid-cols-2 md:grid-cols-4 gap-3 mb-4">
            <div className="bg-secondary/50 rounded-lg p-3">
              <p className="text-xs text-muted-foreground">Probability</p>
              <p className="text-lg font-semibold">{(scan.adwareProbability * 100).toFixed(2)}%</p>
            </div>
            <div className="bg-secondary/50 rounded-lg p-3">
              <p className="text-xs text-muted-foreground">Threats Found</p>
              <p className="text-lg font-semibold">{scan.threatsFound}</p>
            </div>
            <div className="bg-secondary/50 rounded-lg p-3">
              <p className="text-xs text-muted-foreground">Permissions</p>
              <p className="text-lg font-semibold">{scan.featureSummary.totalPermissions}</p>
            </div>
            <div className="bg-secondary/50 rounded-lg p-3">
              <p className="text-xs text-muted-foreground">Ad SDKs</p>
              <p className="text-lg font-semibold">{scan.featureSummary.adSdksDetected}</p>
            </div>
          </div>

          {/* Feature Summary */}
          <div className="mb-4">
            <h4 className="text-sm font-medium text-foreground mb-2">Feature Summary</h4>
            <div className="bg-secondary/30 rounded-lg p-3 space-y-2 text-sm">
              <div className="flex justify-between">
                <span className="text-muted-foreground">Total Permissions</span>
                <span>{scan.featureSummary.totalPermissions}</span>
              </div>
              <div className="flex justify-between">
                <span className="text-muted-foreground">Dangerous Permissions</span>
                <span className="text-destructive">{scan.featureSummary.dangerousPermissions}</span>
              </div>
              <div className="flex justify-between">
                <span className="text-muted-foreground">Ad SDKs Detected</span>
                <span>{scan.featureSummary.adSdksDetected}</span>
              </div>
              <div className="flex justify-between">
                <span className="text-muted-foreground">Tracking SDKs</span>
                <span>{scan.featureSummary.trackingSdks}</span>
              </div>
            </div>
          </div>

          {/* Explanations */}
          {scan.explanations.length > 0 && (
            <div className="mb-4">
              <h4 className="text-sm font-medium text-foreground mb-2">Detection Reasons</h4>
              <ul className="bg-secondary/30 rounded-lg p-3 space-y-1 text-sm">
                {scan.explanations.map((reason, index) => (
                  <li key={index} className="flex items-start gap-2">
                    <span className="text-destructive">•</span>
                    <span className="text-muted-foreground">{reason}</span>
                  </li>
                ))}
              </ul>
            </div>
          )}

          {/* Raw JSON */}
          <div>
            <div className="flex items-center justify-between mb-2">
              <h4 className="text-sm font-medium text-foreground">Raw JSON Data</h4>
              <Button
                variant="ghost"
                size="sm"
                onClick={handleCopyJson}
                className="h-7 text-xs"
              >
                {copied ? (
                  <>
                    <Check className="w-3 h-3 mr-1" />
                    Copied!
                  </>
                ) : (
                  <>
                    <Copy className="w-3 h-3 mr-1" />
                    Copy JSON
                  </>
                )}
              </Button>
            </div>
            <pre className="bg-secondary/50 rounded-lg p-3 text-xs overflow-auto max-h-48 font-mono">
              {JSON.stringify(scan, null, 2)}
            </pre>
          </div>
        </div>
      </DialogContent>
    </Dialog>
  );
}
