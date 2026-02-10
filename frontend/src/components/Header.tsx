import { Shield, Bell, Settings } from "lucide-react";

export function Header() {
  return (
    <header className="border-b border-border bg-card/50 backdrop-blur-sm sticky top-0 z-50">
      <div className="container mx-auto px-6 py-4">
        <div className="flex items-center justify-between">
          <div className="flex items-center gap-3">
            <div className="p-2 rounded-lg bg-primary/10">
              <Shield className="w-6 h-6 text-primary" />
            </div>
            <div>
              <h1 className="text-xl font-bold text-foreground">APK Adware Detector</h1>
              <p className="text-xs text-muted-foreground">Android Security Scanner</p>
            </div>
          </div>
          <div className="flex items-center gap-2">
            <button className="p-2 rounded-lg hover:bg-secondary transition-colors">
              <Bell className="w-5 h-5 text-muted-foreground" />
            </button>
            <button className="p-2 rounded-lg hover:bg-secondary transition-colors">
              <Settings className="w-5 h-5 text-muted-foreground" />
            </button>
            <div className="ml-2 flex items-center gap-2">
              <div className="w-2 h-2 rounded-full bg-success pulse-dot" />
              <span className="text-sm text-muted-foreground">Online</span>
            </div>
          </div>
        </div>
      </div>
    </header>
  );
}
