import React, { useState } from 'react';
import { 
  ArrowUpRight, 
  Ban, 
  X, 
  CheckCircle2, 
  ShieldCheck
} from 'lucide-react';

export default function GlobalThreatAlert({ 
  incident, 
  onNavigateTab, 
  onBlockIp, 
  onDismiss,
  onResolve 
}) {
  const [isBlocking, setIsBlocking] = useState(false);
  const [isResolving, setIsResolving] = useState(false);
  const [blockedSuccess, setBlockedSuccess] = useState(false);

  if (!incident || !incident.has_active_incident || incident.severity === 'NORMAL') {
    return null;
  }

  const classification = incident.classification || "T1498: Denial of Service & Impact";
  const sourceEntity = incident.source_entity || "198.51.100.42:54210";
  const cleanIp = sourceEntity.split(':')[0].trim();
  const targetAsset = incident.target_asset || "Adithyan's MacBook Air";
  const techniqueId = incident.technique_id || "T1498";
  const confidence = incident.confidence || 96;
  const narrative = incident.narrative || "Anomalous ingress telemetry detected across edge sensors.";
  const narrativeSnippet = narrative.length > 170 ? `${narrative.slice(0, 170)}...` : narrative;

  const handleBlock = async (e) => {
    e.stopPropagation();
    try {
      setIsBlocking(true);
      if (onBlockIp) {
        await onBlockIp(cleanIp);
        setBlockedSuccess(true);
      }
    } catch (err) {
      console.error(err);
    } finally {
      setIsBlocking(false);
    }
  };

  const handleResolve = async (e) => {
    e.stopPropagation();
    try {
      setIsResolving(true);
      if (onResolve) {
        await onResolve();
      }
    } catch (err) {
      console.error(err);
    } finally {
      setIsResolving(false);
    }
  };

  const handleDismiss = (e) => {
    e.stopPropagation();
    if (onDismiss) {
      onDismiss();
    }
  };

  const handleNavigate = (e) => {
    e.stopPropagation();
    if (onNavigateTab) {
      onNavigateTab('incident-hub');
    }
  };

  return (
    <div className="fixed top-4 sm:top-5 left-1/2 -translate-x-1/2 z-50 w-[96%] max-w-5xl pointer-events-auto animate-in slide-in-from-top-4 duration-200">
      <div className="bg-white text-gray-900 rounded-2xl border-2 border-rose-500/80 shadow-[0_16px_40px_rgba(225,29,72,0.18)] p-4 sm:p-4.5 sm:px-6 relative overflow-hidden">
        {/* Top Crimson Accent Strip */}
        <div className="absolute top-0 left-0 right-0 h-1 bg-gradient-to-r from-rose-500 via-rose-600 to-amber-500" />

        <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-3.5">
          {/* Left Threat Telemetry */}
          <div className="space-y-1.5 flex-1 min-w-0">
            {/* Badges */}
            <div className="flex items-center gap-2 flex-wrap text-xs">
              <span className="inline-flex items-center gap-1.5 px-2.5 py-0.5 rounded-full bg-rose-50 text-rose-700 font-bold border border-rose-200 text-[11px]">
                <span className="relative flex h-2 w-2">
                  <span className="animate-ping absolute inline-flex h-full w-full rounded-full bg-rose-400 opacity-75" />
                  <span className="relative inline-flex rounded-full h-2 w-2 bg-rose-600" />
                </span>
                Active Intrusion Detected
              </span>

              <span className="px-2 py-0.5 rounded-full bg-gray-100 text-gray-700 font-mono font-semibold text-[11px] border border-gray-200">
                {techniqueId}
              </span>

              <span className="px-2 py-0.5 rounded-full bg-amber-50 text-amber-700 font-mono text-[11px] border border-amber-200 font-medium">
                {confidence}% Neural Confidence
              </span>
            </div>

            {/* Title & Entity Summary */}
            <div className="flex items-baseline gap-2 flex-wrap">
              <h3 className="text-sm sm:text-base font-extrabold text-gray-950 tracking-tight">
                {classification}
              </h3>
              <span className="text-xs text-gray-500 font-mono">
                Attacker: <span className="text-rose-600 font-bold">{sourceEntity}</span> → Target: <span className="text-gray-800 font-semibold">{targetAsset}</span>
              </span>
            </div>

            {/* Narrative snippet */}
            <p className="text-xs text-gray-600 leading-relaxed font-normal line-clamp-1">
              {narrativeSnippet}
            </p>
          </div>

          {/* Right Action Buttons */}
          <div className="flex items-center gap-2 flex-wrap sm:flex-nowrap justify-end pt-2 lg:pt-0 border-t lg:border-t-0 border-gray-100">
            <button
              onClick={handleNavigate}
              className="inline-flex items-center gap-1 px-3.5 py-1.5 rounded-xl text-xs font-bold bg-gray-950 hover:bg-gray-800 text-white shadow-xs transition-all cursor-pointer active:scale-95 whitespace-nowrap"
            >
              <span>Investigate</span>
              <ArrowUpRight className="w-3.5 h-3.5" />
            </button>

            <button
              onClick={handleBlock}
              disabled={isBlocking || blockedSuccess}
              className={`inline-flex items-center gap-1.5 px-3 py-1.5 rounded-xl text-xs font-bold transition-all cursor-pointer active:scale-95 whitespace-nowrap border ${
                blockedSuccess 
                  ? 'bg-emerald-50 text-emerald-700 border-emerald-300' 
                  : 'bg-rose-50 hover:bg-rose-100 text-rose-700 border-rose-200'
              }`}
            >
              {blockedSuccess ? (
                <>
                  <CheckCircle2 className="w-3.5 h-3.5 text-emerald-600" />
                  <span>Blocked ✓</span>
                </>
              ) : (
                <>
                  <Ban className="w-3.5 h-3.5 text-rose-600" />
                  <span>{isBlocking ? "Blocking..." : "Block IP"}</span>
                </>
              )}
            </button>

            <button
              onClick={handleResolve}
              disabled={isResolving}
              className="inline-flex items-center gap-1 px-3 py-1.5 rounded-xl text-xs font-semibold text-gray-600 hover:text-gray-900 hover:bg-gray-100 transition-colors cursor-pointer border border-gray-200 whitespace-nowrap"
              title="Acknowledge and clear this active incident"
            >
              <ShieldCheck className="w-3.5 h-3.5 text-emerald-600" />
              <span>{isResolving ? "Resolving..." : "Neutralize"}</span>
            </button>

            <button
              onClick={handleDismiss}
              className="p-1.5 rounded-lg text-gray-400 hover:text-gray-700 hover:bg-gray-100 transition-colors cursor-pointer ml-1"
              title="Dismiss banner"
              aria-label="Dismiss alert"
            >
              <X className="w-4 h-4" />
            </button>
          </div>
        </div>
      </div>
    </div>
  );
}
