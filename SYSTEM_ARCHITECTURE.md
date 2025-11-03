# System Architecture

```mermaid
graph TB
    A[Historical Log Data] --> B[Phase 1: Data Processor]
    C[Current Session Data] --> D[Phase 1: Data Processor]
    
    B --> E[Phase 2: Geolocation Engine]
    D --> F[Phase 2: Geolocation Engine]
    
    E --> G[Phase 3: AI Modeler]
    F --> H[Phase 3: AI Modeler]
    
    G --> I[User Behavior Models]
    H --> J[Risk Assessment]
    
    I --> J
    J --> K{Risk Score}
    
    K -->|High Risk| L[Phase 4: Discord Alert]
    K -->|Normal| M[Continue Monitoring]
    
    L --> N[Discord Webhook]
    N --> O[Security Team Notification]
    
    subgraph "Phase 1: Ethical Data Governance"
        B[Data Processor]
    end
    
    subgraph "Phase 2: Geolocation Feature Engineering"
        E[Geolocation Engine]
    end
    
    subgraph "Phase 3: AI Model Training & Inference"
        G[AI Modeler - Training]
        H[AI Modeler - Inference]
    end
    
    subgraph "Phase 4: Discord Integration"
        L[Discord Alert System]
    end
    
    style B fill:#e1f5fe
    style E fill:#f3e5f5
    style G fill:#e8f5e8
    style H fill:#e8f5e8
    style L fill:#fff3e0
```