import { AlertTriangle } from 'lucide-react'

function AlertPanel({ alerts }) {
    const formatTime = (timestamp) => {
        if (!timestamp) return ''
        try {
            const date = new Date(timestamp * 1000)
            return date.toLocaleTimeString('vi-VN')
        } catch {
            return ''
        }
    }

    const severityEmoji = {
        critical: '🚨',
        high: '🔶',
        medium: '⚠️',
        low: 'ℹ️',
    }

    if (alerts.length === 0) {
        return (
            <div className="empty-state">
                <AlertTriangle size={48} />
                <p>No alerts detected</p>
                <p style={{ fontSize: '12px', marginTop: '4px', color: 'var(--text-muted)' }}>
                    Security alerts will appear here when threats are detected
                </p>
            </div>
        )
    }

    return (
        <div className="alert-list">
            {alerts.map((alert, i) => (
                <div key={i} className={`alert-item ${alert.severity || 'medium'}`}>
                    <div className="alert-severity">
                        {severityEmoji[alert.severity] || '❓'} {(alert.severity || 'unknown').toUpperCase()} — {alert.detector || 'Unknown'}
                    </div>
                    <div className="alert-message">
                        {alert.message}
                    </div>
                    <div className="alert-meta">
                        {formatTime(alert.timestamp)} | src: {alert.src_ip || 'N/A'} → dst: {alert.dst_ip || 'N/A'}
                    </div>
                </div>
            ))}
        </div>
    )
}

export default AlertPanel
