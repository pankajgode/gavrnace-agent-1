import { BrowserRouter, Routes, Route, Navigate } from 'react-router-dom';
import Sidebar from './components/Sidebar';
import Overview from './pages/Overview';
import Topology from './pages/Topology';
import Alerts from './pages/Alerts';
import OutputGuard from './pages/OutputGuard';
import Honesty from './pages/Honesty';
import RiskRag from './pages/RiskRag';
import Reports from './pages/Reports';
import Config from './pages/Config';
import { SocketProvider } from './hooks/useSocket';

export default function App() {
  return (
    <SocketProvider>
      <BrowserRouter>
        <div className="flex min-h-screen bg-[#090d16] text-white font-sans selection:bg-cyan-500/20 selection:text-cyan-300">
          <Sidebar />
          <main className="flex-1 min-w-0 overflow-y-auto bg-[#090d16]">
            <Routes>
              <Route path="/" element={<Overview />} />
              <Route path="/topology" element={<Topology />} />
              <Route path="/alerts" element={<Alerts />} />
              <Route path="/output-guard" element={<OutputGuard />} />
              <Route path="/honesty" element={<Honesty />} />
              <Route path="/risk-rag" element={<RiskRag />} />
              <Route path="/risk" element={<Navigate to="/risk-rag" replace />} />
              <Route path="/reports" element={<Reports />} />
              <Route path="/config" element={<Config />} />
              <Route path="*" element={<Navigate to="/" replace />} />
            </Routes>
          </main>
        </div>
      </BrowserRouter>
    </SocketProvider>
  );
}
