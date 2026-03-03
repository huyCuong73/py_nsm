import { Globe } from 'lucide-react'

/**
 * GeoMap - Bản đồ IP geolocation
 * 
 * Component này sử dụng React-Leaflet để hiển thị bản đồ vị trí các IP.
 * Hiện tại hiển thị placeholder vì cần tích hợp GeoIP data từ backend.
 * 
 * TODO: Khi backend có GeoIP endpoint, tích hợp react-leaflet với
 * marker cho từng IP source/destination.
 */

function GeoMap({ geoData = [] }) {
    if (geoData.length === 0) {
        return (
            <div className="empty-state" style={{ minHeight: '250px', display: 'flex', flexDirection: 'column', alignItems: 'center', justifyContent: 'center' }}>
                <Globe size={48} />
                <p>GeoIP Map</p>
                <p style={{ fontSize: '12px', marginTop: '4px', color: 'var(--text-muted)' }}>
                    Enable GeoIP in config to see IP locations on the map
                </p>
                <p style={{ fontSize: '11px', marginTop: '8px', color: 'var(--text-muted)' }}>
                    Download GeoLite2-Country.mmdb from MaxMind
                </p>
            </div>
        )
    }

    return (
        <div style={{ height: '300px', borderRadius: 'var(--radius-md)', overflow: 'hidden' }}>
            {/* 
        Khi có dữ liệu GeoIP, render MapContainer ở đây:
        
        import { MapContainer, TileLayer, Marker, Popup } from 'react-leaflet'
        
        <MapContainer center={[20, 0]} zoom={2} style={{ height: '100%', width: '100%' }}>
          <TileLayer
            url="https://{s}.basemaps.cartocdn.com/dark_all/{z}/{x}/{y}{r}.png"
            attribution='&copy; OpenStreetMap'
          />
          {geoData.map((point, i) => (
            <Marker key={i} position={[point.lat, point.lng]}>
              <Popup>{point.ip} - {point.country}</Popup>
            </Marker>
          ))}
        </MapContainer>
      */}
            <div style={{
                height: '100%',
                background: 'linear-gradient(135deg, #0a0e1a 0%, #1a1f35 100%)',
                display: 'flex',
                alignItems: 'center',
                justifyContent: 'center',
                borderRadius: 'var(--radius-md)',
                border: '1px solid var(--border-color)',
            }}>
                <div style={{ textAlign: 'center' }}>
                    <Globe size={64} style={{ color: 'var(--accent-blue)', opacity: 0.3 }} />
                    <p style={{ marginTop: '12px', color: 'var(--text-muted)', fontSize: '13px' }}>
                        {geoData.length} locations tracked
                    </p>
                </div>
            </div>
        </div>
    )
}

export default GeoMap
