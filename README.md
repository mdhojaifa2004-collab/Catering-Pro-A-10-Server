<!-- 25/12/2026 -->

# 🍽️ CaterPro – Backend API

CaterPro Backend is the server-side application of the CaterPro Catering Service Management Platform. It provides RESTful APIs for authentication, user management, catering packages, bookings, payment processing, AI assistance, and dashboard operations.

Built with Node.js, Express.js, and MongoDB, the backend handles business logic, data persistence, authentication, authorization, and secure payment verification.

## 🌐 Production API

- **Live Frontend:** https://cater-pro-indol.vercel.app
- **Backend API:** https://cater-pro-server-ten.vercel.app

## 📂 GitHub Repository

- **Backend Repository:** https://github.com/sami-1368/cater-pro-server
- **Frontend Repository:** https://github.com/sami-1368/cater-pro

## 🛠️ Technology Stack

- Node.js
- Express.js
- MongoDB
- MongoDB Native Driver
- Better Auth
- JWT Verification
- MongoDB Aggregation
- SSLCommerz
- Google Gemini AI
- ImgBB
- Vercel

## ✨ Backend Features

### 🔐 Authentication and Authorization

- Better Auth integration.
- Email and password authentication.
- Google OAuth authentication.
- JWT signature verification.
- Secure session verification.
- Role-based access control (RBAC).
- Protected API endpoints.
- Database-based role and account status validation.
- Admin, Manager, and Customer permissions.

### 👤 User Management

- User profile management.
- Customer and manager management.
- Role management.
- Account status management.
- Admin-controlled user operations.
- Protected profile updates.

### 🍽️ Catering Package Management

- Create catering packages.
- Update existing packages.
- Delete packages.
- Manage package information.
- Manage food menus and items.
- Package search and filtering.
- Sorting and pagination.
- Package ownership validation.

### 📅 Booking Management

- Create customer bookings.
- Server-side booking price calculation.
- Manager booking request management.
- Accept or reject booking requests.
- Booking ownership validation.
- Booking status management.
- Customer booking history.
- Booking cancellation.
- Event progress tracking.

### 🔄 Booking Status Workflow

```text
Pending
   |
   v
Manager Decision
   |
   +----> Rejected
   |
   v
Confirmed
   |
   v
Preparation
   |
   v
In Progress
   |
   v
Completed
   |
   v
Payment Available
   |
   v
Paid
```

### 💳 Payment Management

- SSLCommerz integration.
- Server-side payment amount validation.
- Secure payment initiation.
- Payment success and failure handling.
- Payment gateway response verification.
- Transaction verification.
- Duplicate payment protection.
- Payment status management.
- Customer transaction history.

### 🤖 AI Assistant

- Google Gemini AI integration.
- Catering-related chatbot responses.
- Package and menu assistance.
- Pricing-related information.
- Booking and payment guidance.
- Guest and authenticated-user support.
- Streaming AI responses.

### 📊 Dashboard APIs

- Admin overview and analytics.
- Manager dashboard statistics.
- Customer dashboard information.
- Booking statistics.
- Revenue reporting.
- Transaction information.
- MongoDB aggregation.

## 🔐 Security Features

Security is an important part of the CaterPro backend architecture.

- Better Auth session verification.
- JWT verification using JWKS.
- JWT signature, issuer, audience, and expiration validation.
- Role-based authorization.
- Database-based user role validation.
- Protected API routes.
- Manager booking ownership verification.
- Customer booking ownership verification.
- Server-side price calculation.
- Secure payment verification.
- Duplicate transaction protection.
- Environment-based secret management.
- Bounded pagination and input validation.

## 🗄️ Database

CaterPro uses MongoDB for storing application data.

The backend uses the MongoDB driver to communicate with the database.

Main application data includes:

- Users
- Sessions
- Accounts
- Verification records
- Packages
- Bookings
- Transactions
- Categories

Authentication-related collections are managed through Better Auth.

## 📂 Project Structure

```text
cater-pro-server/
│
├── scripts/
│   └── api_test.mjs
│
├── tests/
│   ├── auth-security.test.mjs
│   ├── deployment-config.test.mjs
│   └── p0-security.test.mjs
│
├── index.js
├── auth-security.js
├── deployment-config.js
├── security-utils.js
│
├── package.json
├── package-lock.json
├── .env.example
├── .gitignore
└── README.md
```

## ⚙️ Installation and Setup

### Prerequisites

Install the following:

- Node.js
- npm
- MongoDB
- Git

### 1. Clone the Repository

```bash
git clone https://github.com/sami-1368/cater-pro-server.git
```

### 2. Navigate to the Project

```bash
cd cater-pro-server
```

### 3. Install Dependencies

```bash
npm install
```

### 4. Configure Environment Variables

Create a `.env` file using `.env.example`.

Configure the required environment variables.

The backend requires configuration for:

| Configuration | Purpose |
|---|---|
| MongoDB | Database connection |
| Better Auth | Authentication security |
| Frontend URL | Frontend origin |
| Backend URL | Backend origin |
| CORS Origins | Allowed frontend origins |
| Google OAuth | Google authentication |
| SSLCommerz | Payment processing |
| ImgBB | Image hosting |
| Gemini AI | AI assistant |

Use the exact environment variable names from `.env.example`.

**Important:** Never commit `.env` or expose API keys, database credentials, OAuth secrets, or payment credentials.

### 5. Run the Development Server

```bash
npm run dev
```

The backend runs locally using the configured development script.

## 🔗 Frontend Integration

The backend communicates with the CaterPro Next.js frontend through REST APIs.

**Production Frontend:**

```text
https://cater-pro-indol.vercel.app
```

**Production Backend:**

```text
https://cater-pro-server-ten.vercel.app
```

Configure the correct frontend origin in the backend environment variables and CORS settings.

## 🧪 Testing

Run all backend tests:

```bash
npm test
```

Run JavaScript syntax checks:

```bash
node --check index.js
node --check auth-security.js
node --check deployment-config.js
```

### API Authentication Testing

The backend includes an API testing script:

```bash
node scripts/api_test.mjs
```

The API test script requires dedicated test account environment variables:

- `API_TEST_CUSTOMER_EMAIL`
- `API_TEST_CUSTOMER_PASSWORD`
- `API_TEST_MANAGER_EMAIL`
- `API_TEST_MANAGER_PASSWORD`
- `API_TEST_ADMIN_EMAIL`
- `API_TEST_ADMIN_PASSWORD`

Use dedicated test accounts. Never expose account credentials or tokens in logs or GitHub.

## 🚀 Deployment

The CaterPro backend is deployed on Vercel.

**Production Backend URL:**

https://cater-pro-server-ten.vercel.app

Deployment configuration and environment variables are managed through the Vercel project settings.

Repository updates pushed to the connected GitHub branch can trigger automatic deployments.

## 🔧 API Overview

The backend provides API functionality for:

| Module | Responsibility |
|---|---|
| Authentication | Login, sessions, JWT verification |
| Users | User and profile management |
| Packages | Catering package management |
| Categories | Package categories |
| Bookings | Booking and event management |
| Transactions | Payment and transaction management |
| Admin | Platform administration |
| Manager | Catering business operations |
| Customer | Customer dashboard operations |
| AI Assistant | Catering chatbot |

For exact endpoint paths, request methods, and required authorization, refer to the route definitions in `index.js`.

## 👨‍💻 Developer

**Name:** Sami Hasan (Hojaifa)

**Role:** Full-Stack Web Developer

- **GitHub:** https://github.com/mdhojaifa2004-collab
- **LinkedIn:** https://www.linkedin.com/in/sami-hasan-hojaifa-020360367/

## 📌 Project Information

| Property | Details |
|---|---|
| Project | CaterPro |
| Application | Backend API |
| Runtime | Node.js |
| Framework | Express.js |
| Database | MongoDB |
| Authentication | Better Auth + JWT |
| Authorization | Role-Based Access Control |
| Payment Gateway | SSLCommerz |
| AI Integration | Google Gemini |
| Image Hosting | ImgBB |
| Deployment | Vercel |

## 📄 License

This project was developed for educational and portfolio purposes.

---

<p align="center">
  <strong>🍽️ CaterPro – Making Every Event Special.</strong>
</p>