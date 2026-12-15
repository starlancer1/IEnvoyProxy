package IEnvoyProxy

import (
	gotls "crypto/tls"
	"net"

	v2rayinternet "github.com/v2fly/v2ray-core/v5/transport/internet"
	xraysplithttp "github.com/xtls/xray-core/transport/internet/splithttp"
)

// Size of the frames the HTTP/2 clients of V2Ray HTTP/2 and XRay XHTTP (h2)
// send.
//
// An HTTP/2 server announces the largest frame it accepts
// (SETTINGS_MAX_FRAME_SIZE). For a request whose body has no known length,
// x/net/http2 allocates a buffer of that size, 512 KB at most, and keeps it
// until the request ends. Every stream of these transports is such a request
// and lasts as long as the proxied connection. nginx announces 16 MB, so each
// connection an app has open through the tunnel holds 512 KB. That does not
// fit a process with a small memory budget (iOS Network Extension).
//
// x/net/http2 has no setting for the size of the frames it sends. The limit
// is therefore applied to what the client is told: the value in the server's
// SETTINGS frames is lowered as it is read from the connection. The client
// then sends smaller frames than the server accepts, which is always allowed.
// The transports hand over their connections through SetHTTP2ConnHook.

const (
	// The range the protocol allows for SETTINGS_MAX_FRAME_SIZE.
	http2MinMaxFrameSize = 1 << 14
	http2MaxMaxFrameSize = 1<<24 - 1

	http2FrameHeaderLen      = 9
	http2FrameSettings       = 0x4
	http2FlagSettingsAck     = 0x1
	http2SettingLen          = 6
	http2SettingMaxFrameSize = 0x5
)

// SetHTTP2MaxSendFrameSize limits the size, in bytes, of the HTTP/2 frames the
// V2Ray HTTP/2 and XRay XHTTP (h2) transports send on connections made
// afterwards, and with it the buffer held per open stream. 16384 is the
// smallest size the protocol has; a smaller value is raised to it. Zero
// removes the limit: frames are as large as the server accepts. Process-wide.
func SetHTTP2MaxSendFrameSize(size int) {
	var hook func(net.Conn) net.Conn
	if size > 0 {
		size = min(max(size, http2MinMaxFrameSize), http2MaxMaxFrameSize)
		hook = func(conn net.Conn) net.Conn {
			return limitHTTP2SendFrameSize(conn, uint32(size))
		}
	}
	v2rayinternet.SetHTTP2ConnHook(hook)
	xraysplithttp.SetHTTP2ConnHook(hook)
}

// limitHTTP2SendFrameSize returns conn with SETTINGS_MAX_FRAME_SIZE lowered to
// size in what is read from it. conn must be the client side of an HTTP/2
// connection on which nothing has been read yet.
func limitHTTP2SendFrameSize(conn net.Conn, size uint32) net.Conn {
	limited := &http2FrameLimitConn{Conn: conn}
	limited.limit = [4]byte{byte(size >> 24), byte(size >> 16), byte(size >> 8), byte(size)}
	// x/net/http2 asks the connection for its TLS state this way.
	if stater, ok := conn.(interface{ ConnectionState() gotls.ConnectionState }); ok {
		return &http2FrameLimitTLSConn{http2FrameLimitConn: limited, stater: stater}
	}
	return limited
}

// http2FrameLimitConn follows the frames read from the server and lowers
// SETTINGS_MAX_FRAME_SIZE in them to limit. Everything else passes unchanged.
// A frame, and a setting, may arrive split over any number of reads, so the
// position is kept between them. Read is not safe for concurrent use, which
// the HTTP/2 client does not do.
type http2FrameLimitConn struct {
	net.Conn
	limit [4]byte // big-endian, as a setting's value is sent

	header     [http2FrameHeaderLen]byte
	headerLen  int  // bytes of the current frame header seen so far
	payload    int  // payload bytes of the current frame not seen yet
	isSettings bool // the current frame carries settings
	offset     int  // position in that frame's payload

	id      uint16 // identifier of the setting at offset
	larger  bool   // its value is above limit, from the bytes seen so far
	decided bool   // its value differs from limit in a byte seen so far
}

func (c *http2FrameLimitConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	b := p[:n]
	for len(b) > 0 {
		if c.payload == 0 {
			k := copy(c.header[c.headerLen:], b)
			c.headerLen += k
			b = b[k:]
			if c.headerLen < http2FrameHeaderLen {
				break
			}
			c.headerLen = 0
			c.payload = int(c.header[0])<<16 | int(c.header[1])<<8 | int(c.header[2])
			// An acknowledgement carries no settings.
			c.isSettings = c.header[3] == http2FrameSettings && c.header[4]&http2FlagSettingsAck == 0
			c.offset = 0
			continue
		}
		k := min(len(b), c.payload)
		if c.isSettings {
			c.lower(b[:k])
		}
		c.payload -= k
		b = b[k:]
	}
	return n, err
}

// lower handles the next bytes of a SETTINGS payload: a sequence of settings,
// each a 2-byte identifier and a 4-byte value. The value is compared with
// limit from its first byte on. Up to the first byte that differs, the two are
// the same, so a value found to be larger becomes limit by replacing that
// byte and those after it, and no byte already handed on has to change.
func (c *http2FrameLimitConn) lower(b []byte) {
	for i := range b {
		switch pos := c.offset % http2SettingLen; pos {
		case 0:
			c.id = uint16(b[i]) << 8
			c.larger, c.decided = false, false
		case 1:
			c.id |= uint16(b[i])
		default:
			if c.id != http2SettingMaxFrameSize {
				break
			}
			want := c.limit[pos-2]
			if !c.decided && b[i] != want {
				c.decided = true
				c.larger = b[i] > want
			}
			if c.larger {
				b[i] = want
			}
		}
		c.offset++
	}
}

type http2FrameLimitTLSConn struct {
	*http2FrameLimitConn
	stater interface{ ConnectionState() gotls.ConnectionState }
}

func (c *http2FrameLimitTLSConn) ConnectionState() gotls.ConnectionState {
	return c.stater.ConnectionState()
}
