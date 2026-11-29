# choloKini — Mini Project

A small storefront and secure checkout sandbox built with Python's standard library and SQLite. It includes a responsive shop UI, account registration and login, persisted carts, order history, saved favorites, product search and sorting, product detail drawers, shipping capture, admin product management, and transactional inventory updates on successful test payments.

## Run it

Requires Python 3.10+; no third-party packages are needed.

```sh
python3 app.py
```

Open http://127.0.0.1:8000. The database file `store.db` is created beside `app.py` on first run.

## Admin product management

To grant admin access, first register the account you want to administer. Stop the server and restart it with `ADMIN_EMAIL` set to that account's email (lowercase). For example:

```sh
ADMIN_EMAIL=you@example.com python3 app.py
```

The app promotes that account to admin on startup. Sign in again and open **Account → Manage products & inventory** to add, edit, or remove products and adjust stock. Keep admin access limited to a trusted account. This environment-based promotion is intended for a local mini project; a deployed system should use a protected admin provisioning workflow.

## Demo checkout

- Sign up with any valid email and a password of at least 10 characters.
- Add items to your bag and continue to checkout.
- Use `4242 4242 4242 4242`, any future expiry, and any 3 digit CVC.
- Payments are simulated locally. No card is sent to a payment processor and no money moves.

## Security and design notes

- Passwords are salted and derived with PBKDF2-HMAC-SHA256 (310,000 rounds); plaintext passwords are never stored.
- Access tokens are signed HS256 JWTs with an eight-hour expiry. For deployment, set a long random `JWT_SECRET` in the environment. The fallback secret is only suitable for local development.
- All user data operations are parameterized SQLite statements. Cart ownership is bound to the authenticated user.
- Checkout validates stock and commits stock decrements, order records, order items, and cart clearing in one SQLite transaction. An idempotency key prevents duplicate order creation on retry.
- The simulated payment module accepts only the test number `4242424242424242` and records a synthetic payment reference. It does not connect to Stripe or any processor.
- Shipping details are captured at checkout and stored with the order. Favorites are stored per account. Admin-only catalog endpoints verify the account role server-side.
- The demo uses bearer tokens in browser local storage to keep the stack small. For a public deployment, use secure, HttpOnly, SameSite cookies, add CSRF controls, rate limiting, HTTPS, and a managed database.

## Routes

`GET /api/products`, `GET /api/products/{id}`, `POST /api/register`, `POST /api/login`, `GET /api/me`, `GET /api/cart`, `POST /api/cart/add`, `POST /api/cart/set`, `DELETE /api/cart/{product_id}`, `GET /api/wishlist`, `POST /api/wishlist`, `DELETE /api/wishlist/{product_id}`, `POST /api/checkout`, `GET /api/orders`, and admin-only `GET/POST /api/admin/products`, `POST/DELETE /api/admin/products/{id}`.

## Store pages

The storefront includes standalone **Our story**, **FAQs**, **Shipping & returns**, and **Contact** pages, linked from the top navigation and footer. Product details include longer descriptions. The contact form saves messages in the local database, and admins can read them from **Account → Manage products & inventory → Contact inbox**. It does not send email. The shipping page explains that this is a demo and does not dispatch real orders. The starter catalog includes 30 sample items across 13 categories; admins can add more.
