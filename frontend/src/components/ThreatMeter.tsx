import { useEffect, useState } from "react";
import { cn } from "@/lib/utils";

interface ThreatMeterProps {
  baseLevel?: number;
}

export function ThreatMeter({ baseLevel = 0 }: ThreatMeterProps) {
  const [level, setLevel] = useState(baseLevel);

  // Only animate if there's actual threat data
  useEffect(() => {
    setLevel(baseLevel);
  }, [baseLevel]);

  const getThreatColor = (value: number) => {
    if (value < 30) return "text-green-500";
    if (value < 60) return "text-yellow-500";
    if (value < 80) return "text-orange-500";
    return "text-red-500";
  };

  const getThreatLabel = (value: number) => {
    if (value < 30) return "Low";
    if (value < 60) return "Moderate";
    if (value < 80) return "High";
    return "Critical";
  };

  const getGradientColor = (value: number) => {
    if (value < 30) return "from-green-500 to-green-400";
    if (value < 60) return "from-yellow-500 to-yellow-400";
    if (value < 80) return "from-orange-500 to-orange-400";
    return "from-red-500 to-red-400";
  };

  return (
    <div className="bg-card border border-border rounded-lg p-6">
      <div className="flex items-center justify-between mb-4">
        <h3 className="text-sm font-medium text-foreground">Live Threat Level</h3>
        <span className={cn("text-xs font-semibold px-2 py-1 rounded", getThreatColor(level), "bg-current/10")}>
          {getThreatLabel(level)}
        </span>
      </div>
      
      {/* Gauge */}
      <div className="relative h-32 flex items-center justify-center mb-4">
        <svg className="w-48 h-24" viewBox="0 0 200 100">
          {/* Background arc */}
          <path
            d="M 20 90 A 80 80 0 0 1 180 90"
            fill="none"
            stroke="currentColor"
            strokeWidth="12"
            className="text-muted/30"
            strokeLinecap="round"
          />
          {/* Colored arc */}
          <path
            d="M 20 90 A 80 80 0 0 1 180 90"
            fill="none"
            stroke="url(#gradient)"
            strokeWidth="12"
            strokeLinecap="round"
            strokeDasharray={`${(level / 100) * 251.2} 251.2`}
            className="transition-all duration-500"
          />
          <defs>
            <linearGradient id="gradient" x1="0%" y1="0%" x2="100%" y2="0%">
              <stop offset="0%" stopColor="#22c55e" />
              <stop offset="33%" stopColor="#eab308" />
              <stop offset="66%" stopColor="#f97316" />
              <stop offset="100%" stopColor="#ef4444" />
            </linearGradient>
          </defs>
          {/* Needle */}
          <g className="transition-transform duration-500" style={{ 
            transform: `rotate(${(level / 100) * 180 - 90}deg)`,
            transformOrigin: '100px 90px'
          }}>
            <line
              x1="100"
              y1="90"
              x2="100"
              y2="30"
              stroke="currentColor"
              strokeWidth="3"
              className="text-foreground"
              strokeLinecap="round"
            />
            <circle cx="100" cy="90" r="6" fill="currentColor" className="text-foreground" />
          </g>
        </svg>
      </div>

      {/* Value display */}
      <div className="text-center">
        <span className={cn("text-4xl font-bold tabular-nums transition-colors duration-300", getThreatColor(level))}>
          {Math.round(level)}
        </span>
        <span className="text-muted-foreground text-lg">/100</span>
      </div>

      {/* Scale labels */}
      <div className="flex justify-between mt-4 text-[10px] text-muted-foreground">
        <span>0</span>
        <span>25</span>
        <span>50</span>
        <span>75</span>
        <span>100</span>
      </div>
      <div className="h-1.5 w-full rounded-full bg-gradient-to-r from-green-500 via-yellow-500 via-orange-500 to-red-500 mt-1" />
    </div>
  );
}
