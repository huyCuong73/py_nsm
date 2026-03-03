import { useState, useEffect, useRef, useCallback } from 'react'
import './index.css'
import Sidebar from './components/Sidebar'
import StatsCard from './components/StatsCard'
import PacketTable from './components/PacketTable'
import AlertPanel from './components/AlertPanel'
import TrafficChart from './components/TrafficChart'
import { Activity, Shield, AlertTriangle, Wifi } from 'lucide-react'

const WS_URL = 'ws://127.0.0.1:8000/ws/packets'
const API_URL = 'http://127.0.0.1:8000'

function App() {
  const [packets, setPackets] = useState([])
  const [alerts, setAlerts] = useState([])
  const [stats, setStats] = useState({
    total_packets: 0,
    total_bytes: 0,
    total_bytes_human: '0 B',
    unique_src_ips: 0,
    unique_dst_ips: 0,
    packets_per_second: 0,
    protocols: {},
    direction: {},
  })
  const [connected, setConnected] = useState(false)
  const [capturing, setCapturing] = useState(false)
  const [trafficHistory, setTrafficHistory] = useState([])
  const wsRef = useRef(null)
  const lastPacketCount = useRef(0)

  // WebSocket connection
  const connectWS = useCallback(() => {
    const ws = new WebSocket(WS_URL)

    ws.onopen = () => {
      setConnected(true)
      console.log('WebSocket connected')
    }

    ws.onmessage = (event) => {
      const data = JSON.parse(event.data)

      if (data.type === 'history') {
        if (data.packets) setPackets(data.packets)
        if (data.alerts) setAlerts(data.alerts)
      } else if (data.type === 'packet') {
        setPackets(prev => [data, ...prev].slice(0, 500))
      } else if (data.type === 'alert') {
        setAlerts(prev => [data, ...prev].slice(0, 100))
      } else if (data.type === 'stats') {
        setStats(data)
      }
    }

    ws.onclose = () => {
      setConnected(false)
      // Auto-reconnect sau 3 giây
      setTimeout(connectWS, 3000)
    }

    ws.onerror = () => {
      ws.close()
    }

    wsRef.current = ws
  }, [])

  useEffect(() => {
    connectWS()
    return () => {
      if (wsRef.current) wsRef.current.close()
    }
  }, [connectWS])

  // Poll stats mỗi 2 giây
  useEffect(() => {
    const interval = setInterval(async () => {
      try {
        const [statsRes, statusRes] = await Promise.all([
          fetch(`${API_URL}/api/stats`),
          fetch(`${API_URL}/api/capture/status`),
        ])
        if (statsRes.ok) {
          const data = await statsRes.json()
          setStats(data)

          // Cập nhật traffic history cho chart
          const now = new Date().toLocaleTimeString('vi-VN', { hour: '2-digit', minute: '2-digit', second: '2-digit' })
          const pps = data.packets_per_second || 0
          setTrafficHistory(prev => [
            ...prev.slice(-30),
            { time: now, packets: pps, bytes: data.total_bytes || 0 }
          ])
        }
        if (statusRes.ok) {
          const status = await statusRes.json()
          setCapturing(status.running)
        }
      } catch (err) {
        // Backend chưa sẵn sàng
      }
    }, 2000)
    return () => clearInterval(interval)
  }, [])

  // Control capture
  const startCapture = async (iface = '', filter = '') => {
    try {
      const res = await fetch(`${API_URL}/api/capture/start?interface=${iface}&bpf_filter=${filter}`, {
        method: 'POST'
      })
      if (res.ok) setCapturing(true)
    } catch (err) {
      console.error('Failed to start capture:', err)
    }
  }

  const stopCapture = async () => {
    try {
      const res = await fetch(`${API_URL}/api/capture/stop`, { method: 'POST' })
      if (res.ok) setCapturing(false)
    } catch (err) {
      console.error('Failed to stop capture:', err)
    }
  }

  // Count alerts by severity
  const alertCounts = alerts.reduce((acc, a) => {
    acc[a.severity] = (acc[a.severity] || 0) + 1
    return acc
  }, {})

  return (
    <div className="app-layout">
      <Sidebar connected={connected} capturing={capturing} />

      <main className="main-content">
        {/* Header */}
        <div className="page-header">
          <div>
            <h1 className="page-title">Dashboard</h1>
            <p className="page-subtitle">Real-time Network Security Monitoring</p>
          </div>
          <div style={{ display: 'flex', gap: '8px' }}>
            {!capturing ? (
              <button className="btn btn-primary" onClick={() => startCapture()}>
                <Activity size={14} /> Start Capture
              </button>
            ) : (
              <button className="btn btn-danger" onClick={stopCapture}>
                <Activity size={14} /> Stop Capture
              </button>
            )}
          </div>
        </div>

        {/* Stats Cards */}
        <div className="stats-grid">
          <StatsCard
            icon={<Activity size={20} />}
            label="Total Packets"
            value={stats.total_packets?.toLocaleString() || '0'}
            change={`${stats.packets_per_second || 0} pkt/s`}
            color="blue"
          />
          <StatsCard
            icon={<Wifi size={20} />}
            label="Total Traffic"
            value={stats.total_bytes_human || '0 B'}
            change={`${stats.unique_src_ips || 0} sources`}
            color="green"
          />
          <StatsCard
            icon={<AlertTriangle size={20} />}
            label="Alerts"
            value={alerts.length.toString()}
            change={`${alertCounts.critical || 0} critical`}
            changeType={alertCounts.critical > 0 ? 'up' : ''}
            color="orange"
          />
          <StatsCard
            icon={<Shield size={20} />}
            label="Unique IPs"
            value={((stats.unique_src_ips || 0) + (stats.unique_dst_ips || 0)).toLocaleString()}
            change={`${stats.unique_dst_ips || 0} destinations`}
            color="purple"
          />
        </div>

        {/* Charts */}
        <div className="charts-grid">
          <div className="card">
            <div className="card-header">
              <span className="card-title">📈 Traffic Over Time</span>
              <span className="card-badge">Live</span>
            </div>
            <TrafficChart data={trafficHistory} />
          </div>
          <div className="card">
            <div className="card-header">
              <span className="card-title">📊 Protocol Distribution</span>
              <span className="card-badge">{Object.keys(stats.protocols || {}).length} protocols</span>
            </div>
            <TrafficChart data={Object.entries(stats.protocols || {}).map(([name, d]) => ({
              name,
              value: d.count,
              percentage: d.percentage,
            }))} type="protocol" />
          </div>
        </div>

        {/* Packets & Alerts */}
        <div className="content-grid">
          <div className="card full-width">
            <div className="card-header">
              <span className="card-title">📡 Live Packets</span>
              <span className="card-badge">{packets.length} captured</span>
            </div>
            <PacketTable packets={packets} />
          </div>
        </div>

        <div className="content-grid">
          <div className="card full-width">
            <div className="card-header">
              <span className="card-title">🚨 Security Alerts</span>
              <span className="card-badge">{alerts.length} alerts</span>
            </div>
            <AlertPanel alerts={alerts} />
          </div>
        </div>
      </main>
    </div>
  )
}

export default App
