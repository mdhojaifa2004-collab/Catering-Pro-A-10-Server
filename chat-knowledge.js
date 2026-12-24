/**
 * CaterPro Assistant — static project knowledge base (backend only).
 *
 * This file documents stable product facts: features, guides, workflows,
 * status rules, FAQs and policies. Live packages, prices, availability, users,
 * bookings, payments and analytics are NEVER stored here — they are always
 * loaded from MongoDB per request and scoped to the verified role.
 */

export const CATERPRO_KNOWLEDGE = {
  project: {
    name: 'CaterPro',
    summary:
      'CaterPro is an online catering marketplace in Bangladesh that connects event hosts (customers) with verified catering businesses (managers), with dedicated dashboards for customers, managers and platform admins.',
    marketplace: 'Bangladesh; all prices and payments are in Bangladeshi Taka (BDT, ৳).',
    corePrinciples: [
      'Transparent pricing: every published package shows a price per person before booking.',
      'No advance payment: customers pay only after the caterer marks the event as Completed. There is no advance or partial payment.',
      'Verified partners: catering managers register with their business details and remain pending until an admin activates their account.',
      'Clear menus: published packages list included menu items with categories and descriptions.',
      'Live booking tracking: customers follow each request from Pending through Confirmed, Preparation, In Progress and Completed.',
      'Role-based dashboards: customers, managers and admins each see only the data their role allows.',
      'AI Assistant: CaterPro Assistant answers questions on public pages for guests and inside all three dashboards for signed-in users, with role-scoped live data.',
    ],
  },

  features: {
    publicPages: [
      { path: '/', name: 'Home', details: 'Overview of CaterPro, how it works, featured published packages and categories.' },
      {
        path: '/packages',
        name: 'Catering Services',
        details:
          'Browsable catalogue of published packages only, with search, category filter, min/max price filter, sorting (newest, price low to high, price high to low) and pagination.',
      },
      {
        path: '/packages/[id]',
        name: 'Package Details',
        details:
          'Published package details: gallery, category, rating, price per person, guest range, included menu, additional info and payment note, serving manager profile summary and related published packages. Drafts and archived packages are not shown publicly.',
      },
      {
        path: '/packages/[id]/book',
        name: 'Booking Request',
        details:
          'Signed-in customers only can submit a booking request for a published package by choosing guest count, event date, venue/location, event type and optional special requirements.',
      },
      { path: '/about', name: 'About Us', details: 'CaterPro mission, vision, platform benefits and team.' },
      { path: '/contact', name: 'Contact', details: 'Contact form, office contact details and FAQs.' },
      { path: '/login', name: 'Login', details: 'Sign in with email and password to access the role-appropriate dashboard.' },
      {
        path: '/register',
        name: 'Register',
        details: 'Create either a Customer account or a Manager (catering partner) account.',
      },
      {
        path: '/payment/success, /payment/cancel',
        name: 'Payment Result Pages',
        details: 'Show whether a gateway payment was verified as successful, cancelled or failed.',
      },
      {
        path: '/dashboard',
        name: 'Role Dashboard Gateway',
        details: 'Sends signed-in users to the correct dashboard for their role (admin, manager or customer).',
      },
    ],
    assistant:
      'CaterPro Assistant is available as a floating chat on public pages (guest access) and inside the Admin, Manager and Customer dashboards. It understands English, Bengali and Banglish (Romanized Bengali/mixed Bengali-English), replies in the detected language, and uses live MongoDB data scoped to the verified role. It is read-only and cannot perform actions.',
  },

  roles: {
    guest: {
      who: 'Visitors who are not signed in, mainly on public pages.',
      can: [
        'Browse published packages, menus, public pricing, guest ranges and active catering partner business summaries.',
        'Register as a customer or manager, log in, and use the contact form.',
        'Ask CaterPro Assistant general questions about CaterPro, services, published packages, menus and public pricing.',
      ],
      cannot: [
        'See private bookings, payments, other users, customer accounts or dashboard analytics.',
        'Submit booking requests or access any dashboard without signing in.',
      ],
    },
    customer: {
      who: 'Event hosts with a CaterPro customer account.',
      can: [
        'Explore published packages and submit booking requests for themselves.',
        'Cancel their own booking request only while it is still Pending.',
        'Track their own bookings through every status and view booking details.',
        'Pay for their own completed events through SSLCommerz and view their own payment/transaction history.',
        'Edit their own profile details and profile photo.',
      ],
      cannot: [
        'See other customers’ bookings, payments or personal data.',
        'Manage packages, categories, users or platform-wide analytics.',
        'Submit bookings for draft/archived packages or outside the package guest range.',
      ],
    },
    manager: {
      who: 'Catering partners with an admin-approved manager account.',
      can: [
        'Create and manage their own catering packages (including published, draft and archived statuses).',
        'Accept (confirm) or reject their own Pending booking requests.',
        'Advance their own confirmed events through Preparation, In Progress and Completed.',
        'View their own booking requests, events, payments and revenue.',
        'Edit their own business profile details and profile photo.',
      ],
      cannot: [
        'Sign in while their account is pending admin approval or inactive.',
        'See other managers’ packages, bookings, revenue, customer lists or platform-wide data.',
        'Mark payments as paid manually; payments are verified through SSLCommerz on completed events.',
      ],
    },
    admin: {
      who: 'CaterPro platform administrators.',
      can: [
        'View platform-wide overview and analytics across users, managers, packages, bookings and transactions.',
        'View all customers and registered users, and manage user roles (customer, manager, admin).',
        'Review catering managers and activate or deactivate manager accounts (pending managers cannot sign in until activated).',
        'Review all packages across the platform and publish/archive or delete them as needed.',
        'Create, update and delete package categories.',
        'View all bookings with status/payment filters and all payment transactions.',
        'View and edit their own admin profile.',
      ],
      notes: [
        'Admins cannot change their own role, and the last remaining admin account cannot be demoted.',
        'Deactivating a manager revokes their sessions; pending accounts become active when an admin assigns a role, except inactive accounts stay inactive.',
        'Admin accounts are not created through public registration.',
      ],
    },
  },

  registration: {
    customer: {
      steps: [
        'Open /register and choose Customer Registration.',
        'Enter full name (2–100 characters), valid email, phone number (10–15 digits), password (at least 8 characters), optional profile photo (JPG/PNG up to 2 MB), and accept the Terms and Privacy Policy.',
        'Submit: the customer account becomes active immediately and the user is signed in and taken to /dashboard/customer.',
      ],
    },
    manager: {
      steps: [
        'Open /register and choose Manager Registration.',
        'Enter full name, catering business name, email, phone, password, optional profile photo and accept the Terms and Privacy Policy.',
        'After submission the manager account is created with status Pending and cannot sign in yet.',
        'A platform admin reviews the manager and activates the account; the manager can sign in only after activation.',
      ],
    },
  },

  bookingWorkflow: {
    summary:
      'A customer selects a published package, submits a booking request, the assigned manager accepts or rejects it, then advances the accepted event to completion. Payment happens only after completion.',
    steps: [
      'Customer opens a published package at /packages/[id] and chooses to book (must be signed in as a customer).',
      'Customer enters guest count (must be within the package minGuests–maxGuests range), event date, venue/location, event type and optional special requirements.',
      'CaterPro calculates total amount on the server as pricePerPerson × guestCount and stores it with the booking; the customer cannot change the price.',
      'The new booking request starts with status Pending and payment status Unpaid, linked to the package’s manager.',
      'While Pending, the customer may cancel the request (status becomes Cancelled).',
      'The manager confirms the request (status Confirmed) or rejects it (status Rejected) while it is Pending.',
      'For an accepted event, the manager advances the stage: Confirmed → Preparation → In Progress → Completed.',
      'When the event is Completed, the customer becomes able to pay the booking total through the gateway.',
    ],
    totalCalculation: 'Total amount = package price per person × guest count. The booking keeps its original price snapshot even if the package price later changes.',
  },

  packageRules: {
    statuses: {
      published: 'Visible on public pages and bookable by customers.',
      draft: 'Saved but hidden from public pages and customers; visible to the owning manager (and admins).',
      archived: 'Hidden from public pages and not bookable; history retained and visible to the owning manager (and admins).',
    },
    fields: [
      'Title/name (at least 4 characters), description, category (selected from admin-managed categories).',
      'Price per person in BDT (must be at least 100).',
      'Minimum guests and maximum guests (each at least 1).',
      'Menu items with name, category (e.g., Main Course, Dessert) and optional description/image.',
      'Gallery images, tags, location, additional info, featured flag and status (published/draft/archived).',
      'Assigned owning manager; new packages are owned by the manager who creates them.',
    ],
    rules: [
      'Only published packages appear on public pages and can receive booking requests.',
      'Guests can book only within the package’s minGuests–maxGuests range.',
      'Managers manage only their own packages; admins can review all packages and publish/archive or delete them.',
      'Categories are managed by admins (create, update, delete) and used to filter/group packages.',
    ],
  },

  eventStatusRules: {
    statuses: [
      { key: 'pending', label: 'Pending', meaning: 'Booking request sent to the caterer; awaiting the manager’s decision.' },
      { key: 'confirmed', label: 'Confirmed', meaning: 'Caterer accepted the booking request.' },
      { key: 'preparation', label: 'Preparation', meaning: 'Menu planning and kitchen preparation.' },
      { key: 'in_progress', label: 'In Progress', meaning: 'Catering service is underway at the venue.' },
      { key: 'completed', label: 'Completed', meaning: 'Event delivered; payment becomes available for the customer.' },
      { key: 'rejected', label: 'Rejected', meaning: 'Caterer declined the pending request.' },
      { key: 'cancelled', label: 'Cancelled', meaning: 'Customer cancelled the request while it was still Pending.' },
    ],
    transitions: [
      'Pending → Confirmed or Rejected (manager decision).',
      'Pending → Cancelled (customer only, while pending).',
      'Confirmed → Preparation → In Progress → Completed (manager advances the event stage).',
      'No other transitions are allowed through the app (for example, rejected/cancelled/completed events cannot be advanced again).',
    ],
    paymentAvailabilityRule:
      'Payment is available only when booking status is Completed and the booking is not already paid or refunded. A completed booking awaiting payment is shown as “awaiting payment”.',
  },

  paymentWorkflow: {
    provider: 'SSLCommerz payment gateway (server-side integration; no card details are stored by CaterPro).',
    currency: 'BDT',
    methods: ['Card', 'bKash', 'Nagad', 'Bank Transfer'],
    steps: [
      'After the event is Completed, the customer starts payment from their booking/payment area and selects a preferred method.',
      'CaterPro creates a payment transaction and redirects the customer to the SSLCommerz hosted gateway page to complete payment.',
      'The booking payment status becomes Pending while the gateway session is active.',
      'CaterPro marks the booking Paid and the transaction Successful only after server-side verification through SSLCommerz callbacks/validation (not from client-side return alone).',
      'The gateway result pages (/payment/success, /payment/cancel) show the verified state.',
      'A cancelled or failed payment attempt does not cancel the booking: the event stays Completed and the customer can retry payment.',
    ],
    statuses: {
      bookingPaymentStatuses: ['unpaid', 'pending', 'paid', 'refunded', 'failed'],
      transactionStatuses: ['successful', 'pending', 'failed', 'refunded'],
    },
    rules: [
      'Payment amount is the booking’s stored total (price per person at booking time × guests), validated server-side.',
      'Duplicate payment protection: if the booking is already paid or a successful transaction already exists, another payment is blocked.',
      'Only the customer who owns the booking can pay for it.',
      'Payment is never available before the manager marks the event Completed; there is no advance or partial payment.',
      'Refund/direct billing issues are handled by CaterPro support/contact channels; the assistant cannot issue refunds.',
    ],
  },

  guides: {
    customer: {
      dashboardRoutes: [
        { path: '/dashboard/customer', name: 'Overview', details: 'Booking summary, upcoming events, payment reminders and quick links.' },
        { path: '/dashboard/customer/packages', name: 'Explore Packages', details: 'Browse published catering packages.' },
        { path: '/dashboard/customer/bookings', name: 'My Bookings', details: 'All own booking requests with status, payment state and detail view (/dashboard/customer/bookings/[id]).' },
        { path: '/dashboard/customer/payments', name: 'Payment History', details: 'Own transactions and payment statuses.' },
        { path: '/dashboard/customer/profile', name: 'My Profile', details: 'Edit own name, phone, profile details and profile photo.' },
      ],
      quickGuide: [
        'To book: open Explore Packages or /packages, choose a published package, submit your event details and wait for the manager decision.',
        'Track status from My Bookings; cancel only while the request is Pending.',
        'Once status is Completed, open the booking/payment section and pay the total through SSLCommerz.',
      ],
    },
    manager: {
      dashboardRoutes: [
        { path: '/dashboard/manager', name: 'Overview', details: 'Own packages, booking request and revenue summary.' },
        { path: '/dashboard/manager/packages', name: 'My Packages', details: 'Create, edit, delete and set visibility (published/draft/archived) for own packages.' },
        { path: '/dashboard/manager/bookings', name: 'Booking Requests', details: 'View own booking requests and confirm or reject Pending ones.' },
        { path: '/dashboard/manager/events', name: 'Events', details: 'Advance accepted events through Preparation, In Progress and Completed.' },
        { path: '/dashboard/manager/payments', name: 'Payments & Revenue', details: 'Own transaction records and revenue; only successful transactions count as revenue.' },
        { path: '/dashboard/manager/profile', name: 'Business Profile', details: 'Edit own business name, description, address, contact number, response time and profile photo.' },
      ],
      quickGuide: [
        'To receive bookings: create a package, fill menu/pricing/guest range and publish it.',
        'Respond to Pending requests quickly by confirming or rejecting them.',
        'After the event is delivered, advance the event to Completed so the customer can pay.',
        'Managers see only their own business data; they cannot view other managers’ packages, bookings or revenue.',
      ],
    },
    admin: {
      dashboardRoutes: [
        { path: '/dashboard/admin', name: 'Overview', details: 'Platform-wide metrics, charts and popular packages.' },
        { path: '/dashboard/admin/customers', name: 'Customers', details: 'Customer accounts overview.' },
        { path: '/dashboard/admin/managers', name: 'Catering Managers', details: 'Review manager accounts and activate/deactivate them.' },
        { path: '/dashboard/admin/roles', name: 'Role Management', details: 'View registered users and change roles (customer, manager, admin).' },
        { path: '/dashboard/admin/packages', name: 'All Packages', details: 'Review packages across the platform; publish/archive or delete.' },
        { path: '/dashboard/admin/categories', name: 'Categories', details: 'Create, update and delete package categories.' },
        { path: '/dashboard/admin/bookings', name: 'All Bookings', details: 'All platform bookings with status and payment filters.' },
        { path: '/dashboard/admin/transactions', name: 'Transactions', details: 'All payment attempts (successful, pending, failed, refunded) and totals.' },
        { path: '/dashboard/admin/profile', name: 'My Profile', details: 'View and edit own admin profile and profile photo.' },
      ],
      quickGuide: [
        'Approve new managers by setting their account status to active; deactivate managers who should lose access.',
        'Use Role Management carefully: an admin cannot change their own role and at least one admin must remain.',
        'Use Categories to keep packages organized, and All Packages to publish/archive or remove inappropriate listings.',
      ],
    },
  },

  faqs: [
    { question: 'When do I pay for my booking?', answer: 'You pay only after the caterer marks your event as Completed. There is no advance or partial payment.' },
    { question: 'Can I cancel a booking request?', answer: 'Yes, while the request is still Pending, from your customer bookings. Once the caterer confirms it, contact support for help.' },
    { question: 'How is the total amount calculated?', answer: 'Total amount = package price per person × guest count (for example, 500 BDT × 200 guests = 100,000 BDT). The server calculates and stores it when you book.' },
    { question: 'How can my catering business join?', answer: 'Register on /register as a Manager with your business details. An admin reviews and activates your account; you can sign in after approval.' },
    { question: 'Why can’t a new manager sign in yet?', answer: 'Manager registrations stay Pending until an admin approves/activates the account.' },
    { question: 'Which payment methods are supported?', answer: 'Card, bKash, Nagad and Bank Transfer through the SSLCommerz gateway. Your booking is marked Paid only after the server verifies the payment.' },
    { question: 'What if my payment fails or is cancelled?', answer: 'The booking is not cancelled; it stays Completed and you can retry payment from your booking/payment area.' },
    { question: 'Can I book a draft or archived package?', answer: 'No. Only published packages are visible publicly and open for booking requests.' },
    { question: 'Can I book for guests outside the package range?', answer: 'No. The guest count must be at least the package minimum and at most its maximum guest limit.' },
    { question: 'How do I contact support?', answer: 'Use the contact page, email hello@caterpro.com, or call +880 1700-000000.' },
  ],

  policies: [
    'Payment policy: no advance or partial payment; payment is available only after the event is marked Completed and is verified through SSLCommerz.',
    'Cancellation policy: customers can self-cancel a booking request only while it is Pending; after manager confirmation, contact support.',
    'Booking price policy: the total is calculated server-side as price per person × guests and fixed in the booking snapshot.',
    'Partner verification policy: manager accounts require admin approval before sign-in; admins may deactivate manager accounts, which revokes access.',
    'Access control policy: dashboards and data are role-scoped; guests and users must never access private data outside their role or ownership.',
    'Privacy and security policy: passwords and API keys are never shared; card details are entered only on the SSLCommerz gateway and not stored by CaterPro; CaterPro Assistant never reveals private user or payment data to unauthorized users.',
    'Role changes: only admins can manage roles; admins cannot change their own role and the last admin cannot be demoted.',
    'Refund/billing disputes: contact CaterPro support; the assistant cannot issue refunds or modify bookings/payments.',
  ],

  support: {
    businessAddress: 'House 12, Road 5, Banani, Dhaka 1213, Bangladesh',
    phone: '+880 1700-000000',
    email: 'hello@caterpro.com',
    note: 'The contact form says messages are answered within one business day.',
  },
};

/**
 * Full knowledge text (all roles). Kept for completeness and tooling.
 */
export const CATERPRO_KNOWLEDGE_TEXT = [
  'CATERPRO PROJECT KNOWLEDGE BASE (stable product facts; live packages, prices, availability, users, bookings and payments come only from the LIVE CONTEXT DATA JSON provided separately):',
  JSON.stringify(CATERPRO_KNOWLEDGE),
].join('\n');

/**
 * Role-focused knowledge slices. Each role's assistant prompt only receives
 * the facts that role is allowed to use, which keeps prompts small and avoids
 * sending unnecessary internal guidance to guests/customers. Strings are built
 * once at startup so every request reuses identical, cache-friendly text.
 */
const K = CATERPRO_KNOWLEDGE;

const ROLE_KNOWLEDGE_OBJECT = {
  guest: {
    project: K.project,
    publicPages: K.features.publicPages,
    assistant: K.features.assistant,
    guestRole: K.roles.guest,
    registration: K.registration,
    bookingWorkflow: K.bookingWorkflow,
    packageRules: K.packageRules,
    eventStatusRules: K.eventStatusRules,
    paymentWorkflow: K.paymentWorkflow,
    faqs: K.faqs,
    policies: K.policies,
    support: K.support,
  },
  customer: {
    project: K.project,
    features: K.features,
    customerRole: K.roles.customer,
    customerRegistration: K.registration.customer,
    bookingWorkflow: K.bookingWorkflow,
    packageRules: K.packageRules,
    eventStatusRules: K.eventStatusRules,
    paymentWorkflow: K.paymentWorkflow,
    customerGuide: K.guides.customer,
    faqs: K.faqs,
    policies: K.policies,
    support: K.support,
  },
  manager: {
    project: K.project,
    managerRole: K.roles.manager,
    managerRegistration: K.registration.manager,
    packageRules: K.packageRules,
    eventStatusRules: K.eventStatusRules,
    paymentWorkflow: K.paymentWorkflow,
    managerGuide: K.guides.manager,
    faqs: K.faqs,
    policies: K.policies,
    support: K.support,
  },
  admin: {
    project: K.project,
    features: K.features,
    adminRole: K.roles.admin,
    managerRegistration: K.registration.manager,
    bookingWorkflow: K.bookingWorkflow,
    packageRules: K.packageRules,
    eventStatusRules: K.eventStatusRules,
    paymentWorkflow: K.paymentWorkflow,
    adminGuide: K.guides.admin,
    customerGuide: K.guides.customer,
    managerGuide: K.guides.manager,
    faqs: K.faqs,
    policies: K.policies,
    support: K.support,
  },
};

export const CATERPRO_ROLE_KNOWLEDGE = Object.fromEntries(
  Object.entries(ROLE_KNOWLEDGE_OBJECT).map(([role, data]) => [
    role,
    `CATERPRO PROJECT KNOWLEDGE BASE for the ${role.toUpperCase()} assistant (stable product facts; live packages, prices, availability, users, bookings and payments come ONLY from the LIVE CONTEXT DATA JSON):\n${JSON.stringify(data)}`,
  ])
);
