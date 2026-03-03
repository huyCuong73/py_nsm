import {
    AreaChart, Area, XAxis, YAxis, CartesianGrid, Tooltip, ResponsiveContainer,
    PieChart, Pie, Cell, Legend,
} from 'recharts'

const COLORS = ['#38bdf8', '#a78bfa', '#34d399', '#fbbf24', '#fb923c', '#f87171', '#22d3ee', '#e879f9']

function TrafficChart({ data, type = 'time' }) {
    if (type === 'protocol') {
        return <ProtocolChart data={data} />
    }
    return <TimeChart data={data} />
}

function TimeChart({ data }) {
    if (!data || data.length === 0) {
        return (
            <div className="chart-container" style={{ display: 'flex', alignItems: 'center', justifyContent: 'center', color: 'var(--text-muted)' }}>
                <p>Waiting for data...</p>
            </div>
        )
    }

    return (
        <div className="chart-container">
            <ResponsiveContainer width="100%" height="100%">
                <AreaChart data={data} margin={{ top: 10, right: 10, left: 0, bottom: 0 }}>
                    <defs>
                        <linearGradient id="colorPackets" x1="0" y1="0" x2="0" y2="1">
                            <stop offset="5%" stopColor="#38bdf8" stopOpacity={0.3} />
                            <stop offset="95%" stopColor="#38bdf8" stopOpacity={0} />
                        </linearGradient>
                    </defs>
                    <CartesianGrid strokeDasharray="3 3" stroke="rgba(42, 48, 80, 0.5)" />
                    <XAxis
                        dataKey="time"
                        tick={{ fill: '#64748b', fontSize: 10 }}
                        axisLine={{ stroke: '#2a3050' }}
                        tickLine={false}
                    />
                    <YAxis
                        tick={{ fill: '#64748b', fontSize: 10 }}
                        axisLine={{ stroke: '#2a3050' }}
                        tickLine={false}
                    />
                    <Tooltip
                        contentStyle={{
                            background: '#1a1f35',
                            border: '1px solid #2a3050',
                            borderRadius: '8px',
                            fontSize: '12px',
                            color: '#e2e8f0',
                        }}
                    />
                    <Area
                        type="monotone"
                        dataKey="packets"
                        stroke="#38bdf8"
                        strokeWidth={2}
                        fillOpacity={1}
                        fill="url(#colorPackets)"
                        name="Packets/s"
                    />
                </AreaChart>
            </ResponsiveContainer>
        </div>
    )
}

function ProtocolChart({ data }) {
    if (!data || data.length === 0) {
        return (
            <div className="chart-container" style={{ display: 'flex', alignItems: 'center', justifyContent: 'center', color: 'var(--text-muted)' }}>
                <p>No protocol data yet</p>
            </div>
        )
    }

    return (
        <div className="chart-container">
            <ResponsiveContainer width="100%" height="100%">
                <PieChart>
                    <Pie
                        data={data}
                        cx="50%"
                        cy="50%"
                        innerRadius={60}
                        outerRadius={100}
                        paddingAngle={3}
                        dataKey="value"
                        nameKey="name"
                    >
                        {data.map((entry, index) => (
                            <Cell key={`cell-${index}`} fill={COLORS[index % COLORS.length]} />
                        ))}
                    </Pie>
                    <Tooltip
                        contentStyle={{
                            background: '#1a1f35',
                            border: '1px solid #2a3050',
                            borderRadius: '8px',
                            fontSize: '12px',
                            color: '#e2e8f0',
                        }}
                        formatter={(value, name) => [`${value} packets`, name]}
                    />
                    <Legend
                        wrapperStyle={{ fontSize: '11px', color: '#94a3b8' }}
                    />
                </PieChart>
            </ResponsiveContainer>
        </div>
    )
}

export default TrafficChart
