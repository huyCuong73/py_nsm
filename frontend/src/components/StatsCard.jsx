function StatsCard({ icon, label, value, change, changeType, color }) {
    return (
        <div className={`stat-card ${color}`}>
            <div className={`stat-icon ${color}`}>
                {icon}
            </div>
            <div className="stat-value">{value}</div>
            <div className="stat-label">{label}</div>
            {change && (
                <div className={`stat-change ${changeType || ''}`}>
                    {change}
                </div>
            )}
        </div>
    )
}

export default StatsCard
