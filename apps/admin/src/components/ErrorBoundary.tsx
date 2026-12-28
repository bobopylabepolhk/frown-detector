'use client';

import React, { Component, type ErrorInfo, type ReactNode } from 'react';
import { AlertTriangle, RotateCcw } from 'lucide-react';

interface ErrorBoundaryProps {
  children: ReactNode;
  title?: string;
  onReset?: () => void;
}

interface ErrorBoundaryState {
  hasError: boolean;
  errorMessage: string;
}

export class ErrorBoundary extends Component<ErrorBoundaryProps, ErrorBoundaryState> {
  constructor(props: ErrorBoundaryProps) {
    super(props);
    this.state = { hasError: false, errorMessage: '' };
  }

  static getDerivedStateFromError(error: Error): ErrorBoundaryState {
    return {
      hasError: true,
      errorMessage: error?.message || 'Unexpected rendering error occurred.',
    };
  }

  componentDidCatch(_error: Error, _errorInfo: ErrorInfo) {
    // Error details intentionally kept in local UI state without sending raw PII externally.
  }

  private handleReset = () => {
    this.setState({ hasError: false, errorMessage: '' });
    this.props.onReset?.();
  };

  render() {
    if (this.state.hasError) {
      return (
        <div
          role="alert"
          className="fd-card fd-error-state"
          data-testid="error-boundary-fallback"
        >
          <div className="fd-error-state__header">
            <AlertTriangle size={20} />
            <h3>{this.props.title ?? 'Component failed to render safely'}</h3>
          </div>
          <p className="fd-muted">{this.state.errorMessage}</p>
          <button
            type="button"
            className="fd-btn fd-btn--secondary"
            onClick={this.handleReset}
          >
            <RotateCcw size={15} />
            Reset View
          </button>
        </div>
      );
    }

    return this.props.children;
  }
}
