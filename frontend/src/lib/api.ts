const API_BASE_URL = "http://localhost:8000";

export interface ScanResult {
  id: string;
  fileName: string;
  packageName: string;
  size: string;
  scanDate: string;
  status: "clean" | "adware";
  threatsFound: number;
  adwareProbability: number;
  explanations: string[];
  featureSummary: {
    totalPermissions: number;
    dangerousPermissions: number;
    adSdksDetected: number;
    trackingSdks: number;
  };
}

export interface Stats {
  totalScans: number;
  adwareDetected: number;
  cleanFiles: number;
  detectionRate: number;
  avgAdwareProbability: number;  // Average probability of detected adware files
}

export interface UploadResponse {
  success: boolean;
  message: string;
  scanResult?: ScanResult;
}

export type ScanStep = "uploading" | "extracting" | "detecting" | "reporting" | "complete" | "saved" | "error";

export interface ScanProgressEvent {
  step: ScanStep;
  progress?: number;
  message?: string;
  result?: {
    package_name: string;
    file_size_kb: number;
    verdict: string;
    adware_probability: number;
    threats_found: number;
    explanations: string[];
    total_permissions: number;
    dangerous_permissions: number;
    ad_sdks_detected: number;
    tracking_sdks: number;
  };
  scanResult?: ScanResult;
}

/**
 * Upload and scan an APK file with real-time SSE progress updates
 */
export function scanApkWithProgress(
  file: File,
  onProgress: (event: ScanProgressEvent) => void
): { abort: () => void; promise: Promise<ScanResult | null> } {
  const abortController = new AbortController();
  
  const promise = new Promise<ScanResult | null>(async (resolve, reject) => {
    const formData = new FormData();
    formData.append("file", file);

    try {
      const response = await fetch(`${API_BASE_URL}/api/scan/stream`, {
        method: "POST",
        body: formData,
        signal: abortController.signal,
      });

      if (!response.ok) {
        const error = await response.json();
        throw new Error(error.detail || "Failed to scan APK");
      }

      const reader = response.body?.getReader();
      if (!reader) {
        throw new Error("No response body");
      }

      const decoder = new TextDecoder();
      let buffer = "";
      let finalResult: ScanResult | null = null;

      while (true) {
        const { done, value } = await reader.read();
        if (done) break;

        buffer += decoder.decode(value, { stream: true });
        const lines = buffer.split("\n\n");
        buffer = lines.pop() || "";

        for (const line of lines) {
          if (line.startsWith("data: ")) {
            try {
              const eventData: ScanProgressEvent = JSON.parse(line.slice(6));
              onProgress(eventData);
              
              if (eventData.step === "saved" && eventData.scanResult) {
                finalResult = eventData.scanResult;
              }
              
              if (eventData.step === "error") {
                reject(new Error(eventData.message || "Scan failed"));
                return;
              }
            } catch (e) {
              console.error("Failed to parse SSE event:", e);
            }
          }
        }
      }

      resolve(finalResult);
    } catch (error) {
      if ((error as Error).name === "AbortError") {
        resolve(null);
      } else {
        reject(error);
      }
    }
  });

  return {
    abort: () => abortController.abort(),
    promise,
  };
}

/**
 * Upload and scan an APK file
 */
export async function scanApk(file: File): Promise<UploadResponse> {
  const formData = new FormData();
  formData.append("file", file);

  const response = await fetch(`${API_BASE_URL}/api/scan`, {
    method: "POST",
    body: formData,
  });

  if (!response.ok) {
    const error = await response.json();
    throw new Error(error.detail || "Failed to scan APK");
  }

  return response.json();
}

/**
 * Get all scan results
 */
export async function getScans(limit = 50): Promise<ScanResult[]> {
  const response = await fetch(`${API_BASE_URL}/api/scans?limit=${limit}`);
  
  if (!response.ok) {
    throw new Error("Failed to fetch scans");
  }

  return response.json();
}

/**
 * Get dashboard statistics
 */
export async function getStats(): Promise<Stats> {
  const response = await fetch(`${API_BASE_URL}/api/stats`);
  
  if (!response.ok) {
    throw new Error("Failed to fetch stats");
  }

  return response.json();
}

export interface WeeklyData {
  day: string;
  adware: number;
  clean: number;
}

/**
 * Get weekly scan statistics grouped by day
 */
export async function getWeeklyStats(): Promise<WeeklyData[]> {
  const response = await fetch(`${API_BASE_URL}/api/stats/weekly`);
  
  if (!response.ok) {
    throw new Error("Failed to fetch weekly stats");
  }

  return response.json();
}

/**
 * Get a specific scan by ID
 */
export async function getScan(id: string): Promise<ScanResult> {
  const response = await fetch(`${API_BASE_URL}/api/scan/${id}`);
  
  if (!response.ok) {
    throw new Error("Scan not found");
  }

  return response.json();
}
