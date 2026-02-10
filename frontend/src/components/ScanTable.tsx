import { ShieldAlert, ShieldCheck, Clock, Eye } from "lucide-react";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from "@/components/ui/table";
import { ScanResult } from "@/lib/api";

export type { ScanResult };

interface ScanTableProps {
  scans: ScanResult[];
  onViewDetails?: (scan: ScanResult) => void;
}

const statusConfig: Record<string, { icon: typeof ShieldCheck; label: string; className: string }> = {
  clean: {
    icon: ShieldCheck,
    label: "Clean",
    className: "bg-success/10 text-success border-success/20",
  },
  adware: {
    icon: ShieldAlert,
    label: "Adware Detected",
    className: "bg-destructive/10 text-destructive border-destructive/20",
  },
  scanning: {
    icon: Clock,
    label: "Scanning...",
    className: "bg-primary/10 text-primary border-primary/20",
  },
};

export function ScanTable({ scans, onViewDetails }: ScanTableProps) {
  if (!scans || scans.length === 0) {
    return (
      <div className="card-glow rounded-lg border border-border p-8 text-center">
        <p className="text-muted-foreground">No scans yet. Upload an APK to get started.</p>
      </div>
    );
  }

  return (
    <div className="card-glow rounded-lg border border-border overflow-hidden">
      <Table>
        <TableHeader>
          <TableRow className="border-border hover:bg-transparent">
            <TableHead className="text-muted-foreground font-medium">File Name</TableHead>
            <TableHead className="text-muted-foreground font-medium">Package</TableHead>
            <TableHead className="text-muted-foreground font-medium">Size</TableHead>
            <TableHead className="text-muted-foreground font-medium">Date</TableHead>
            <TableHead className="text-muted-foreground font-medium">Status</TableHead>
            <TableHead className="text-muted-foreground font-medium text-right">Threats</TableHead>
            <TableHead className="text-muted-foreground font-medium text-center">Details</TableHead>
          </TableRow>
        </TableHeader>
        <TableBody>
          {scans.map((scan, index) => {
            const config = statusConfig[scan.status] || statusConfig.clean;
            const StatusIcon = config.icon;
            return (
              <TableRow 
                key={scan.id} 
                className="border-border hover:bg-secondary/50 opacity-0 animate-fade-in"
                style={{ animationDelay: `${index * 100}ms` }}
              >
                <TableCell className="font-mono text-sm">{scan.fileName}</TableCell>
                <TableCell className="font-mono text-sm text-muted-foreground">{scan.packageName}</TableCell>
                <TableCell className="text-muted-foreground">{scan.size}</TableCell>
                <TableCell className="text-muted-foreground">{scan.scanDate}</TableCell>
                <TableCell>
                  <Badge variant="outline" className={`${config.className} border gap-1.5`}>
                    <StatusIcon className="w-3 h-3" />
                    {config.label}
                  </Badge>
                </TableCell>
                <TableCell className="text-right">
                  <span className={scan.threatsFound > 0 ? "text-destructive font-semibold" : "text-muted-foreground"}>
                    {scan.threatsFound}
                  </span>
                </TableCell>
                <TableCell className="text-center">
                  <Button
                    variant="ghost"
                    size="sm"
                    onClick={() => onViewDetails?.(scan)}
                    className="h-8 px-2 hover:bg-primary/10"
                  >
                    <Eye className="w-4 h-4 mr-1" />
                    View
                  </Button>
                </TableCell>
              </TableRow>
            );
          })}
        </TableBody>
      </Table>
    </div>
  );
}
