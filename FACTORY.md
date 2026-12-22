# Factory Design (`FACTORY.md`)

## 1. Seats & Roles

| Seat | Role | Harness | Model |
| :--- | :--- | :--- | :--- |
| `@planner` | Spec analysis, architecture, task breakdown | `<HARNESS>` | `<MODEL>` |
| `@builder` | Implementation, `Dockerfile`, `RUN.md`, UI | `<HARNESS>` | `<MODEL>` |
| `@verifier` | Spec audit, local testing, container check | `<HARNESS>` | `<MODEL>` |

## 2. Design Choices
- **3-Seat Separation of Concerns**: Separating planning, building, and verification prevents rubber-stamping and ensures every stage is audited against the spec before sign-off.
- **Generic Mandates**: All mandates in `mandates/` are task-agnostic and reusable on any backend/UI project.

## 3. Cost & Time
- **Total Wall-Clock Time**: `<FILL IN AFTER RUN>`
- **Model & Token Usage**: See `usage.json` (or list non-Claude/Codex model usage here).

## 4. Catching & Recovering from Bad Work
- `<DESCRIBE A REAL EXAMPLE FROM room.json WHERE @verifier CAUGHT A BUG AND @builder FIXED IT>`

