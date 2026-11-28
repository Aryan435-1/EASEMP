import { StrictMode, Component } from 'react'
import { createRoot } from 'react-dom/client'
import './index.css'
import App from './App.jsx'

class ErrorBoundary extends Component {
  constructor(props) {
    super(props);
    this.state = { hasError: false, error: null, info: null };
  }
  static getDerivedStateFromError(error) {
    return { hasError: true, error };
  }
  componentDidCatch(_error, info) {
    this.setState({ info });
  }
  render() {
    if (this.state.hasError) {
      return (
        <div style={{
          background: '#0b0f19', color: '#f8fafc', minHeight: '100vh',
          display: 'flex', alignItems: 'flex-start', justifyContent: 'center',
          padding: '60px 24px', fontFamily: 'system-ui, sans-serif'
        }}>
          <div style={{
            background: '#1e293b', border: '1px solid #334155', borderRadius: 16,
            padding: 32, maxWidth: 800, width: '100%'
          }}>
            <h2 style={{ color: '#ef4444', margin: '0 0 12px 0' }}>Dashboard error</h2>
            <p style={{ color: '#94a3b8', margin: '0 0 16px 0' }}>
              {this.state.error?.message ?? 'An unexpected error occurred.'}
            </p>
            <pre style={{
              background: '#0d1322', color: '#94a3b8', borderRadius: 8,
              padding: 16, fontSize: '0.8rem', overflowX: 'auto', whiteSpace: 'pre-wrap'
            }}>
              {this.state.info?.componentStack ?? ''}
            </pre>
          </div>
        </div>
      );
    }
    return this.props.children;
  }
}

createRoot(document.getElementById('root')).render(
  <StrictMode>
    <ErrorBoundary>
      <App />
    </ErrorBoundary>
  </StrictMode>,
)
