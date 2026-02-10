import { useState, useCallback, useEffect, useRef } from "react";
import { Shield, ShieldAlert, ShieldCheck, Activity, TrendingUp, BarChart3 } from "lucide-react";
import { Header } from "@/components/Header";
import { StatCard } from "@/components/StatCard";
import { UploadZone } from "@/components/UploadZone";
import { ScanTable } from "@/components/ScanTable";
import { ScanningModal } from "@/components/ScanningModal";
import { ScanDetailsModal } from "@/components/ScanDetailsModal";
// import { ThreatMeter } from "@/components/ThreatMeter";
import { ThreatHistogram } from "@/components/ThreatHistogram";
import { toast } from "sonner";
import { scanApkWithProgress, getScans, getStats, Stats, ScanResult, ScanStep, ScanProgressEvent } from "@/lib/api";

export default function Index() {
  const [scans, setScans] = useState<ScanResult[]>([]);
  const [stats, setStats] = useState<Stats>({
    totalScans: 0,
    adwareDetected: 0,
    cleanFiles: 0,
    detectionRate: 0,
    avgAdwareProbability: 0,
  });
  const [isScanning, setIsScanning] = useState(false);
  const [currentFile, setCurrentFile] = useState<File | null>(null);
  const [isLoading, setIsLoading] = useState(true);
  
  // Scan details modal state
  const [selectedScan, setSelectedScan] = useState<ScanResult | null>(null);
  const [isDetailsOpen, setIsDetailsOpen] = useState(false);
  
  // SSE progress tracking state
  const [scanStep, setScanStep] = useState<ScanStep>("uploading");
  const [scanProgress, setScanProgress] = useState(0);
  const [scanMessage, setScanMessage] = useState("");
  const abortScanRef = useRef<(() => void) | null>(null);

  // Handle viewing scan details
  const handleViewDetails = useCallback((scan: ScanResult) => {
    setSelectedScan(scan);
    setIsDetailsOpen(true);
  }, []);

  // Function to load data from API
  const loadData = useCallback(async () => {
    try {
      console.log("Loading data from API...");
      const [scansData, statsData] = await Promise.all([
        getScans(),
        getStats(),
      ]);
      console.log("Scans loaded:", scansData);
      console.log("Stats loaded:", statsData);
      setScans(scansData);
      setStats(statsData);
    } catch (error) {
      console.error("Failed to load data:", error);
      toast.error("Failed to connect to server", {
        description: "Make sure the backend is running on http://localhost:8000",
      });
    } finally {
      setIsLoading(false);
    }
  }, []);

  // Load initial data from API on mount
  useEffect(() => {
    loadData();
  }, [loadData]);

  const handleFileSelect = useCallback(async (file: File) => {
    setCurrentFile(file);
    setIsScanning(true);
    setScanStep("uploading");
    setScanProgress(0);
    setScanMessage("Starting scan...");

    // Handle SSE progress events
    const handleProgress = (event: ScanProgressEvent) => {
      console.log("SSE Progress:", event);
      setScanStep(event.step);
      if (event.progress !== undefined) {
        setScanProgress(event.progress);
      }
      if (event.message) {
        setScanMessage(event.message);
      }
    };

    try {
      const { abort, promise } = scanApkWithProgress(file, handleProgress);
      abortScanRef.current = abort;

      const result = await promise;

      if (result) {
        console.log("Scan complete:", result);
        // Add new scan to the beginning of the list
        setScans((prev) => [result, ...prev]);
        
        // Refresh stats from the database
        const updatedStats = await getStats();
        setStats(updatedStats);

        if (result.status === "clean") {
          toast.success("✅ CLEAN", {
            description: `${result.fileName} is safe. No adware detected.`,
          });
        } else {
          toast.error("🚨 ADWARE DETECTED!", {
            description: `Adware patterns found in ${result.fileName}`,
          });
        }
      }
    } catch (error) {
      console.error("Scan failed:", error);
      toast.error("Scan Failed", {
        description: error instanceof Error ? error.message : "Unknown error occurred",
      });
    } finally {
      setIsScanning(false);
      setCurrentFile(null);
      abortScanRef.current = null;
    }
  }, []);

  // Calculate threat level for meter (based on recent scans) - commented out with ThreatMeter
  // const recentThreatLevel = scans.length > 0 
  //   ? Math.round((scans.filter(s => s.status === "adware").length / Math.min(scans.length, 10)) * 100)
  //   : 0;

  // Show loading state
  if (isLoading) {
    return (
      <div className="min-h-screen bg-background flex items-center justify-center">
        <div className="text-center">
          <Shield className="w-12 h-12 text-primary animate-pulse mx-auto mb-4" />
          <p className="text-muted-foreground">Loading dashboard...</p>
        </div>
      </div>
    );
  }

  return (
    <div className="min-h-screen bg-background">
      <Header />
      
      <main className="container mx-auto px-6 py-8">
        {/* Stats Grid */}
        <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-4 gap-4 mb-8">
          <StatCard
            title="Total Scans"
            value={stats.totalScans}
            icon={Activity}
            trend="All time"
          />
          <StatCard
            title="Adware Detected"
            value={stats.adwareDetected}
            icon={ShieldAlert}
            trend={stats.adwareDetected > 0 ? `Avg. ${stats.avgAdwareProbability.toFixed(1)}% probability` : "No adware detected yet"}
            variant="destructive"
          />
          <StatCard
            title="Clean Files"
            value={stats.cleanFiles}
            icon={ShieldCheck}
            trend="Safe to use"
            variant="success"
          />
          {/* <StatCard
            title="Scan Accuracy"
            value="99.7%"
            icon={TrendingUp}
            trend="Based on latest signatures"
            variant="default"
          /> */}
        </div>

        {/* Adware Analytics */}
        <div className="grid grid-cols-1 gap-4 mb-8">
          <div>
            <h2 className="text-lg font-semibold text-foreground mb-4 flex items-center gap-2">
              <BarChart3 className="w-5 h-5 text-primary" />
              Adware Analytics
            </h2>
            <ThreatHistogram />
          </div>
          {/* System Status - ThreatMeter commented out
          <div>
            <h2 className="text-lg font-semibold text-foreground mb-4 flex items-center gap-2">
              <Activity className="w-5 h-5 text-primary" />
              System Status
            </h2>
            <ThreatMeter baseLevel={recentThreatLevel} />
          </div>
          */}
        </div>

        {/* Upload Section */}
        <div className="mb-8">
          <h2 className="text-lg font-semibold text-foreground mb-4 flex items-center gap-2">
            <Shield className="w-5 h-5 text-primary" />
            Scan New APK
          </h2>
          <UploadZone onFileSelect={handleFileSelect} />
        </div>

        {/* Recent Scans */}
        <div>
          <h2 className="text-lg font-semibold text-foreground mb-4 flex items-center gap-2">
            <Activity className="w-5 h-5 text-primary" />
            Recent Scans
          </h2>
          <ScanTable scans={scans} onViewDetails={handleViewDetails} />
        </div>
      </main>

      {/* Footer */}
      <footer className="border-t border-border bg-card/50 py-3">
        <div className="container mx-auto px-6 flex items-center justify-center gap-2">
          <Shield className="h-4 w-4 text-primary" />
          <span className="text-xs text-muted-foreground">Powered by</span>
          <span className="text-sm font-bold text-primary tracking-wide">NeuroSecNet</span>
          <span className="text-sm font-bold text-primary tracking-wide">Dawood UET</span>

          {/* <span className="text-xs text-muted-foreground/60">(Duet)</span> */}
          <span className="ml-2 px-1.5 py-0.5 text-[10px] font-medium bg-primary/10 text-primary rounded">v0.1</span>
        </div>
      </footer>

      <ScanningModal
        isOpen={isScanning}
        fileName={currentFile?.name || ""}
        currentStep={scanStep}
        progress={scanProgress}
        message={scanMessage}
      />

      <ScanDetailsModal
        isOpen={isDetailsOpen}
        onClose={() => setIsDetailsOpen(false)}
        scan={selectedScan}
      />
    </div>
  );
}
