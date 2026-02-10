import { useState, useEffect } from "react";
import { BarChart, Bar, XAxis, YAxis, Tooltip, ResponsiveContainer } from "recharts";
import { getWeeklyStats, WeeklyData } from "@/lib/api";

// Empty initial state - data will come from actual scans
const initialData: WeeklyData[] = [
  { day: "Mon", adware: 0, clean: 0 },
  { day: "Tue", adware: 0, clean: 0 },
  { day: "Wed", adware: 0, clean: 0 },
  { day: "Thu", adware: 0, clean: 0 },
  { day: "Fri", adware: 0, clean: 0 },
  { day: "Sat", adware: 0, clean: 0 },
  { day: "Sun", adware: 0, clean: 0 },
];

export function ThreatHistogram() {
  const [data, setData] = useState<WeeklyData[]>(initialData);

  // Fetch real data from API
  useEffect(() => {
    const fetchData = async () => {
      try {
        const weeklyData = await getWeeklyStats();
        console.log("Weekly stats loaded:", weeklyData);
        setData(weeklyData);
      } catch (error) {
        console.error("Failed to fetch weekly stats:", error);
      }
    };
    
    fetchData();
    
    // Refresh every 30 seconds to keep data updated
    const interval = setInterval(fetchData, 30000);
    return () => clearInterval(interval);
  }, []);

  return (
    <div className="bg-card border border-border rounded-lg p-6">
      <div className="flex items-center justify-between mb-6">
        <h3 className="text-sm font-medium text-foreground">Weekly Scan Activity</h3>
        <div className="flex items-center gap-4 text-xs">
          <div className="flex items-center gap-1.5">
            <div className="w-2.5 h-2.5 rounded-sm bg-red-500" />
            <span className="text-muted-foreground">Adware Detected</span>
          </div>
          <div className="flex items-center gap-1.5">
            <div className="w-2.5 h-2.5 rounded-sm bg-green-500" />
            <span className="text-muted-foreground">Clean</span>
          </div>
        </div>
      </div>

      <div className="h-[200px]">
        <ResponsiveContainer width="100%" height="100%">
          <BarChart data={data} barGap={2}>
            <XAxis 
              dataKey="day" 
              axisLine={false}
              tickLine={false}
              tick={{ fill: 'hsl(var(--muted-foreground))', fontSize: 11 }}
            />
            <YAxis 
              axisLine={false}
              tickLine={false}
              tick={{ fill: 'hsl(var(--muted-foreground))', fontSize: 11 }}
            />
            <Tooltip
              contentStyle={{
                backgroundColor: 'hsl(var(--card))',
                border: '1px solid hsl(var(--border))',
                borderRadius: '8px',
                fontSize: '12px',
              }}
              labelStyle={{ color: 'hsl(var(--foreground))' }}
            />
            <Bar dataKey="adware" name="Adware Detected" stackId="a" fill="#ef4444" radius={[0, 0, 0, 0]} />
            <Bar dataKey="clean" name="Clean" stackId="a" fill="#22c55e" radius={[4, 4, 0, 0]} />
          </BarChart>
        </ResponsiveContainer>
      </div>
    </div>
  );
}
