import { useRef, useEffect } from 'react'
import { Activity } from 'lucide-react'

function PacketTable({ packets }) {
    const tableEndRef = useRef(null)

    const getProtocolClass = (proto) => {
        if (!proto) return ''
        const p = proto.toLowerCase()
        if (p.includes('tcp')) return 'tcp'
        if (p.includes('udp')) return 'udp'
        if (p.includes('icmp')) return 'icmp'
        if (p.includes('dns')) return 'dns'
        if (p.includes('http')) return 'http'
        if (p.includes('arp')) return 'arp'
        return ''
    }

    if (packets.length === 0) {
        return (
            <div className="empty-state">
                <Activity size={48} />
                <p>No packets captured yet</p>
                <p style={{ fontSize: '12px', marginTop: '4px', color: 'var(--text-muted)' }}>
                    Start a capture to see live packets
                </p>
            </div>
        )
    }

    return (
        <div className="packet-table-container">
            <table className="packet-table">
                <thead>
                    <tr>
                        <th>Time</th>
                        <th>Source</th>
                        <th>Destination</th>
                        <th>Protocol</th>
                        <th>Length</th>
                        <th>Direction</th>
                        <th>Info</th>
                    </tr>
                </thead>
                <tbody>
                    {packets.map((pkt, i) => (
                        <tr key={i}>
                            <td style={{ fontSize: '11px', color: 'var(--text-muted)' }}>
                                {pkt.timestamp?.split(' ')[1] || pkt.timestamp || ''}
                            </td>
                            <td>
                                {pkt.src_ip || '—'}
                                {pkt.src_port ? `:${pkt.src_port}` : ''}
                            </td>
                            <td>
                                {pkt.dst_ip || '—'}
                                {pkt.dst_port ? `:${pkt.dst_port}` : ''}
                            </td>
                            <td>
                                <span className={`protocol-badge ${getProtocolClass(pkt.protocol)}`}>
                                    {pkt.protocol || 'Unknown'}
                                </span>
                            </td>
                            <td>{pkt.length || 0}</td>
                            <td>
                                {pkt.direction && (
                                    <span className={`direction-badge ${pkt.direction}`}>
                                        {pkt.direction}
                                    </span>
                                )}
                            </td>
                            <td style={{ maxWidth: '300px' }}>
                                {pkt.summary || pkt.tcp_flags || ''}
                            </td>
                        </tr>
                    ))}
                </tbody>
            </table>
        </div>
    )
}

export default PacketTable
