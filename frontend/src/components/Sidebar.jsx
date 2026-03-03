import {
    LayoutDashboard, Activity, Shield, Globe,
    Settings, FileText, AlertTriangle, Terminal
} from 'lucide-react'

function Sidebar({ connected, capturing }) {
    return (
        <aside className="sidebar">
            <div className="sidebar-brand">
                <h1>🛡️ Py_nsm</h1>
                <p>Network Security Monitor</p>
            </div>

            <div className="sidebar-section">
                <div className="sidebar-section-title">Monitor</div>
                <div className="sidebar-item active">
                    <LayoutDashboard size={18} />
                    <span>Dashboard</span>
                </div>
                <div className="sidebar-item">
                    <Activity size={18} />
                    <span>Live Capture</span>
                </div>
                <div className="sidebar-item">
                    <AlertTriangle size={18} />
                    <span>Alerts</span>
                </div>
            </div>

            <div className="sidebar-section">
                <div className="sidebar-section-title">Analysis</div>
                <div className="sidebar-item">
                    <Globe size={18} />
                    <span>GeoIP Map</span>
                </div>
                <div className="sidebar-item">
                    <Shield size={18} />
                    <span>Detection Rules</span>
                </div>
                <div className="sidebar-item">
                    <FileText size={18} />
                    <span>Reports</span>
                </div>
            </div>

            <div className="sidebar-section">
                <div className="sidebar-section-title">System</div>
                <div className="sidebar-item">
                    <Terminal size={18} />
                    <span>Console</span>
                </div>
                <div className="sidebar-item">
                    <Settings size={18} />
                    <span>Settings</span>
                </div>
            </div>

            <div className="sidebar-status">
                <div className="status-indicator">
                    <span className={`status-dot ${connected ? 'connected' : ''}`}></span>
                    <span>{connected ? 'Connected' : 'Disconnected'}</span>
                </div>
                {capturing && (
                    <div className="status-indicator" style={{ marginTop: '8px' }}>
                        <span className="status-dot connected" style={{ background: '#f87171', boxShadow: '0 0 8px #f87171' }}></span>
                        <span style={{ color: '#f87171' }}>Capturing...</span>
                    </div>
                )}
            </div>
        </aside>
    )
}

export default Sidebar
