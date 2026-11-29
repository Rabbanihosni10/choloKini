"""CholoKini demo storefront: stdlib-only API with SQLite, HS256 JWT, and sandbox checkout."""
from __future__ import annotations
import base64, hashlib, hmac, json, os, re, secrets, sqlite3, time
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlparse

ROOT = Path(__file__).parent
DB_PATH = Path(os.environ.get('CHOLOKINI_DB', ROOT / 'store.db'))
SECRET = os.environ.get('JWT_SECRET', '')
if len(SECRET) < 32:
    SECRET = hashlib.sha256((SECRET or 'local-development-only-change-this-secret').encode()).hexdigest()
TOKEN_TTL = 60 * 60 * 8

@contextmanager
def db():
    con = sqlite3.connect(DB_PATH, timeout=10)
    con.row_factory = sqlite3.Row
    con.execute('PRAGMA foreign_keys=ON')
    try:
        yield con
        con.commit()
    except Exception:
        con.rollback()
        raise
    finally:
        con.close()

def b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b'=').decode()
def jwt_create(uid: int) -> str:
    head = b64(b'{"alg":"HS256","typ":"JWT"}')
    body = b64(json.dumps({'sub':str(uid),'iat':int(time.time()),'exp':int(time.time())+TOKEN_TTL}).encode())
    sig = b64(hmac.new(SECRET.encode(), f'{head}.{body}'.encode(), hashlib.sha256).digest())
    return f'{head}.{body}.{sig}'
def jwt_user(token: str) -> int:
    try:
        head, body, sig = token.split('.')
        expected = b64(hmac.new(SECRET.encode(), f'{head}.{body}'.encode(), hashlib.sha256).digest())
        if not hmac.compare_digest(sig, expected): raise ValueError()
        data = json.loads(base64.urlsafe_b64decode(body + '=' * (-len(body) % 4)))
        if data.get('exp', 0) < time.time(): raise ValueError()
        return int(data['sub'])
    except Exception: raise ApiError(401, 'Please sign in to continue.')

def init_db():
    with db() as c:
        c.executescript('''
        CREATE TABLE IF NOT EXISTS users(id INTEGER PRIMARY KEY, email TEXT UNIQUE NOT NULL, salt BLOB NOT NULL, password_hash BLOB NOT NULL, created_at INTEGER NOT NULL, role TEXT NOT NULL DEFAULT 'customer');
        CREATE TABLE IF NOT EXISTS products(id INTEGER PRIMARY KEY, name TEXT NOT NULL, category TEXT NOT NULL, description TEXT NOT NULL, price_cents INTEGER NOT NULL CHECK(price_cents>=0), stock INTEGER NOT NULL CHECK(stock>=0), emoji TEXT NOT NULL);
        CREATE TABLE IF NOT EXISTS cart_items(user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE, product_id INTEGER NOT NULL REFERENCES products(id), quantity INTEGER NOT NULL CHECK(quantity>0), PRIMARY KEY(user_id,product_id));
        CREATE TABLE IF NOT EXISTS orders(id TEXT PRIMARY KEY, user_id INTEGER NOT NULL REFERENCES users(id), total_cents INTEGER NOT NULL, status TEXT NOT NULL, payment_ref TEXT NOT NULL, created_at INTEGER NOT NULL, shipping_json TEXT NOT NULL DEFAULT '{}');
        CREATE TABLE IF NOT EXISTS order_items(order_id TEXT NOT NULL REFERENCES orders(id), product_id INTEGER NOT NULL, name TEXT NOT NULL, quantity INTEGER NOT NULL, unit_price_cents INTEGER NOT NULL, PRIMARY KEY(order_id,product_id));
        CREATE TABLE IF NOT EXISTS wishlist(user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE, product_id INTEGER NOT NULL REFERENCES products(id) ON DELETE CASCADE, PRIMARY KEY(user_id,product_id));
        ''')
        # Upgrade databases created by earlier versions without losing customer data.
        user_cols={r['name'] for r in c.execute('PRAGMA table_info(users)')}
        if 'role' not in user_cols: c.execute("ALTER TABLE users ADD COLUMN role TEXT NOT NULL DEFAULT 'customer'")
        order_cols={r['name'] for r in c.execute('PRAGMA table_info(orders)')}
        if 'shipping_json' not in order_cols: c.execute("ALTER TABLE orders ADD COLUMN shipping_json TEXT NOT NULL DEFAULT '{}'")
        admin_email=os.environ.get('ADMIN_EMAIL','').strip().lower()
        if admin_email: c.execute("UPDATE users SET role='admin' WHERE email=?",(admin_email,))
        if c.execute('SELECT COUNT(*) FROM products').fetchone()[0] == 0:
            c.executemany('INSERT INTO products(name,category,description,price_cents,stock,emoji) VALUES(?,?,?,?,?,?)', [
                ('Everyday Tote','Accessories','A roomy everyday carryall, made for the little things.',2400,18,'👜'),
                ('Cloud Knit','Clothing','Soft cotton knit with an easy, relaxed fit.',5800,12,'🧶'),
                ('Sunday Mug','Home','A hand-finished ceramic mug for slower mornings.',1800,24,'☕'),
                ('Field Notes Set','Stationery','Three pocket notebooks ready for your next big idea.',1400,30,'📓'),
                ('Weekend Cap','Accessories','A low-profile cotton cap for sunny days out.',3200,15,'🧢'),
                ('Studio Candle','Home','Warm cedar and citrus in a reusable glass vessel.',3600,9,'🕯️'),
            ])

class ApiError(Exception):
    def __init__(self, status, message): self.status=status; self.message=message

def product_json(row):
    return {'id':row['id'],'name':row['name'],'category':row['category'],'description':row['description'],'priceCents':row['price_cents'],'stock':row['stock'],'emoji':row['emoji']}

def cart_json(c, uid):
    rows = c.execute('SELECT p.*, ci.quantity FROM cart_items ci JOIN products p ON p.id=ci.product_id WHERE ci.user_id=? ORDER BY p.id',(uid,)).fetchall()
    items=[{**product_json(r),'quantity':r['quantity']} for r in rows]
    return {'items':items,'totalCents':sum(x['priceCents']*x['quantity'] for x in items)}

class Handler(BaseHTTPRequestHandler):
    server_version='CholoKini/1.0'
    def log_message(self, fmt, *args): print(f'{self.address_string()} - {fmt % args}')
    def send_json(self, status, data):
        raw=json.dumps(data).encode(); self.send_response(status); self.send_header('Content-Type','application/json; charset=utf-8'); self.send_header('Content-Length',str(len(raw))); self.send_header('Cache-Control','no-store'); self.end_headers(); self.wfile.write(raw)
    def body(self):
        n=int(self.headers.get('Content-Length','0'))
        if n>20000: raise ApiError(413,'Request too large.')
        try: return json.loads(self.rfile.read(n) or b'{}')
        except Exception: raise ApiError(400,'Invalid JSON request.')
    def user(self):
        auth=self.headers.get('Authorization','')
        if not auth.startswith('Bearer '): raise ApiError(401,'Please sign in to continue.')
        return jwt_user(auth[7:])
    def admin(self, c):
        uid=self.user(); row=c.execute('SELECT role FROM users WHERE id=?',(uid,)).fetchone()
        if not row: raise ApiError(401,'Please sign in to continue.')
        if row['role']!='admin': raise ApiError(403,'Admin access is required.')
        return uid
    def do_GET(self):
        try:
            path=urlparse(self.path).path
            with db() as c:
                if path=='/api/products': return self.send_json(200,{'products':[product_json(x) for x in c.execute('SELECT * FROM products ORDER BY id')]})
                m=re.fullmatch(r'/api/products/(\d+)',path)
                if m:
                    p=c.execute('SELECT * FROM products WHERE id=?',(int(m.group(1)),)).fetchone()
                    if not p: raise ApiError(404,'Item not found.')
                    return self.send_json(200,{'product':product_json(p)})
                if path=='/api/me':
                    uid=self.user(); user=c.execute('SELECT email,role FROM users WHERE id=?',(uid,)).fetchone()
                    if not user: raise ApiError(401,'Account not found.')
                    return self.send_json(200,{'email':user['email'],'isAdmin':user['role']=='admin','cart':cart_json(c,uid)})
                if path=='/api/cart': return self.send_json(200,cart_json(c,self.user()))
                if path=='/api/wishlist':
                    uid=self.user(); return self.send_json(200,{'products':[product_json(x) for x in c.execute('SELECT p.* FROM wishlist w JOIN products p ON p.id=w.product_id WHERE w.user_id=? ORDER BY p.name',(uid,))]})
                if path=='/api/admin/products':
                    self.admin(c); return self.send_json(200,{'products':[product_json(x) for x in c.execute('SELECT * FROM products ORDER BY id')]})
                if path=='/api/orders':
                    uid=self.user(); orders=c.execute('SELECT * FROM orders WHERE user_id=? ORDER BY created_at DESC',(uid,)).fetchall()
                    return self.send_json(200,{'orders':[{'id':o['id'],'totalCents':o['total_cents'],'status':o['status'],'createdAt':o['created_at'],'shipping':json.loads(o['shipping_json']),'items':[dict(x) for x in c.execute('SELECT name,quantity,unit_price_cents FROM order_items WHERE order_id=?',(o['id'],))]} for o in orders]})
            if path=='/': return self.static('index.html','text/html; charset=utf-8')
            if path.startswith('/static/'):
                file=(ROOT / path.lstrip('/')).resolve()
                if ROOT not in file.parents: raise ApiError(404,'Not found.')
                mime='text/css; charset=utf-8' if file.suffix=='.css' else 'application/javascript; charset=utf-8'
                return self.static(file.relative_to(ROOT),mime)
            raise ApiError(404,'Not found.')
        except ApiError as e: self.send_json(e.status,{'error':e.message})
        except Exception as e: print('GET error:',e); self.send_json(500,{'error':'Something went wrong.'})
    def static(self, rel, mime):
        file=ROOT/rel
        if not file.is_file(): return self.send_json(404,{'error':'Not found.'})
        raw=file.read_bytes(); self.send_response(200); self.send_header('Content-Type',mime); self.send_header('Content-Length',str(len(raw))); self.send_header('X-Content-Type-Options','nosniff'); self.send_header('Content-Security-Policy',"default-src 'self'; style-src 'self'; script-src 'self'; connect-src 'self'; img-src 'self' data:"); self.end_headers(); self.wfile.write(raw)
    def do_POST(self):
        try:
            path=urlparse(self.path).path; data=self.body()
            with db() as c:
                if path=='/api/register':
                    email=str(data.get('email','')).strip().lower(); password=data.get('password','')
                    if len(email)>254 or not re.fullmatch(r'[^\s@]+@[^\s@]+\.[^\s@]+',email): raise ApiError(400,'Enter a valid email address.')
                    if not isinstance(password,str) or len(password)<10 or len(password)>200: raise ApiError(400,'Use a password between 10 and 200 characters.')
                    salt=secrets.token_bytes(16); ph=hashlib.pbkdf2_hmac('sha256',password.encode(),salt,310000)
                    try: cur=c.execute('INSERT INTO users(email,salt,password_hash,created_at) VALUES(?,?,?,?)',(email,salt,ph,int(time.time())))
                    except sqlite3.IntegrityError: raise ApiError(409,'An account with that email already exists.')
                    return self.send_json(201,{'token':jwt_create(cur.lastrowid),'email':email})
                if path=='/api/login':
                    email=str(data.get('email','')).strip().lower(); password=data.get('password','')
                    row=c.execute('SELECT * FROM users WHERE email=?',(email,)).fetchone()
                    # Constant-cost fallback makes unknown email attempts comparable.
                    salt=row['salt'] if row else bytes(16); expected=row['password_hash'] if row else bytes(32)
                    actual=hashlib.pbkdf2_hmac('sha256',str(password).encode(),salt,310000)
                    if not row or not hmac.compare_digest(actual,expected): raise ApiError(401,'Email or password is incorrect.')
                    return self.send_json(200,{'token':jwt_create(row['id']),'email':row['email']})
                if path=='/api/wishlist':
                    uid=self.user()
                    try: pid=int(data.get('productId'))
                    except Exception: raise ApiError(400,'Choose a valid item.')
                    if not c.execute('SELECT 1 FROM products WHERE id=?',(pid,)).fetchone(): raise ApiError(404,'Item not found.')
                    c.execute('INSERT OR IGNORE INTO wishlist(user_id,product_id) VALUES(?,?)',(uid,pid))
                    return self.send_json(200,{'products':[product_json(x) for x in c.execute('SELECT p.* FROM wishlist w JOIN products p ON p.id=w.product_id WHERE w.user_id=? ORDER BY p.name',(uid,))]})
                if path=='/api/admin/products':
                    self.admin(c); p=self.validate_product(data)
                    cur=c.execute('INSERT INTO products(name,category,description,price_cents,stock,emoji) VALUES(?,?,?,?,?,?)',(p['name'],p['category'],p['description'],p['priceCents'],p['stock'],p['emoji']))
                    return self.send_json(201,{'product':product_json(c.execute('SELECT * FROM products WHERE id=?',(cur.lastrowid,)).fetchone())})
                m=re.fullmatch(r'/api/admin/products/(\d+)',path)
                if m:
                    self.admin(c); pid=int(m.group(1)); p=self.validate_product(data)
                    changed=c.execute('UPDATE products SET name=?,category=?,description=?,price_cents=?,stock=?,emoji=? WHERE id=?',(p['name'],p['category'],p['description'],p['priceCents'],p['stock'],p['emoji'],pid)).rowcount
                    if not changed: raise ApiError(404,'Item not found.')
                    return self.send_json(200,{'product':product_json(c.execute('SELECT * FROM products WHERE id=?',(pid,)).fetchone())})
                if path.startswith('/api/cart/'):
                    uid=self.user(); pid=data.get('productId'); quantity=data.get('quantity',1)
                    try: pid=int(pid); quantity=int(quantity)
                    except Exception: raise ApiError(400,'Choose a valid item and quantity.')
                    if quantity<1 or quantity>20: raise ApiError(400,'Quantity must be between 1 and 20.')
                    product=c.execute('SELECT stock FROM products WHERE id=?',(pid,)).fetchone()
                    if not product: raise ApiError(404,'Item not found.')
                    current=c.execute('SELECT quantity FROM cart_items WHERE user_id=? AND product_id=?',(uid,pid)).fetchone()
                    newqty=quantity if path.endswith('/set') else (current['quantity'] if current else 0)+quantity
                    if newqty>product['stock']: raise ApiError(409,'That quantity is not available.')
                    c.execute('INSERT INTO cart_items(user_id,product_id,quantity) VALUES(?,?,?) ON CONFLICT(user_id,product_id) DO UPDATE SET quantity=excluded.quantity',(uid,pid,newqty))
                    return self.send_json(200,cart_json(c,uid))
                if path=='/api/checkout':
                    uid=self.user(); idem=self.headers.get('Idempotency-Key','')
                    if not re.fullmatch(r'[a-f0-9-]{16,64}',idem): raise ApiError(400,'Checkout request key is missing.')
                    prior=c.execute('SELECT * FROM orders WHERE id=? AND user_id=?',(idem,uid)).fetchone()
                    if prior: return self.send_json(200,{'orderId':prior['id'],'totalCents':prior['total_cents'],'status':prior['status'],'replayed':True})
                    cart=cart_json(c,uid)
                    if not cart['items']: raise ApiError(400,'Your bag is empty.')
                    ship=data.get('shipping',{})
                    keys=('name','address','city','postalCode','country')
                    if not isinstance(ship,dict) or any(not isinstance(ship.get(k),str) or not ship[k].strip() for k in keys): raise ApiError(400,'Complete all shipping details before placing the order.')
                    if any(len(ship[k].strip())>120 for k in keys): raise ApiError(400,'Shipping details are too long.')
                    card=str(data.get('cardNumber','')).replace(' ','').replace('-','')
                    if card!='4242424242424242': raise ApiError(402,'Sandbox payment declined. Try the test card shown below.')
                    if data.get('failPayment'): raise ApiError(402,'Sandbox payment declined.')
                    # Single transaction: stock validation/decrement, order record, and cart clear.
                    for item in cart['items']:
                        changed=c.execute('UPDATE products SET stock=stock-? WHERE id=? AND stock>=?',(item['quantity'],item['id'],item['quantity'])).rowcount
                        if not changed: raise ApiError(409,f"{item['name']} no longer has enough stock. Your bag is unchanged.")
                    c.execute('INSERT INTO orders(id,user_id,total_cents,status,payment_ref,created_at,shipping_json) VALUES(?,?,?,?,?,?,?)',(idem,uid,cart['totalCents'],'paid','sandbox_'+secrets.token_hex(8),int(time.time()),json.dumps({k:ship[k].strip() for k in keys})))
                    for x in cart['items']: c.execute('INSERT INTO order_items(order_id,product_id,name,quantity,unit_price_cents) VALUES(?,?,?,?,?)',(idem,x['id'],x['name'],x['quantity'],x['priceCents']))
                    c.execute('DELETE FROM cart_items WHERE user_id=?',(uid,))
                    return self.send_json(201,{'orderId':idem,'totalCents':cart['totalCents'],'status':'paid','replayed':False})
            raise ApiError(404,'Not found.')
        except ApiError as e: self.send_json(e.status,{'error':e.message})
        except Exception as e: print('POST error:',e); self.send_json(500,{'error':'Something went wrong.'})
    def do_DELETE(self):
        try:
            path=urlparse(self.path).path
            if path.startswith('/api/admin/products/'):
                with db() as c:
                    self.admin(c); m=re.fullmatch(r'/api/admin/products/(\d+)',path)
                    if not m: raise ApiError(404,'Not found.')
                    pid=int(m.group(1)); c.execute('DELETE FROM cart_items WHERE product_id=?',(pid,)); c.execute('DELETE FROM wishlist WHERE product_id=?',(pid,)); c.execute('DELETE FROM products WHERE id=?',(pid,)); return self.send_json(200,{'ok':True})
            uid=self.user()
            if path.startswith('/api/wishlist/'):
                m=re.fullmatch(r'/api/wishlist/(\d+)',path)
                if not m: raise ApiError(404,'Not found.')
                with db() as c:
                    c.execute('DELETE FROM wishlist WHERE user_id=? AND product_id=?',(uid,int(m.group(1))))
                    return self.send_json(200,{'ok':True})
            m=re.fullmatch(r'/api/cart/(\d+)',path)
            if not m: raise ApiError(404,'Not found.')
            with db() as c:
                c.execute('DELETE FROM cart_items WHERE user_id=? AND product_id=?',(uid,int(m.group(1))))
                return self.send_json(200,cart_json(c,uid))
        except ApiError as e: self.send_json(e.status,{'error':e.message})
        except Exception as e: print('DELETE error:',e); self.send_json(500,{'error':'Something went wrong.'})

    def validate_product(self,data):
        try:
            name=str(data.get('name','')).strip(); category=str(data.get('category','')).strip(); description=str(data.get('description','')).strip(); emoji=str(data.get('emoji','📦')).strip(); price=int(data.get('priceCents')); stock=int(data.get('stock'))
        except Exception: raise ApiError(400,'Enter a valid price and stock quantity.')
        if not name or len(name)>100 or category not in ('Home','Accessories','Clothing','Stationery') or not description or len(description)>500 or len(emoji)>8: raise ApiError(400,'Check the product name, category, description, and icon.')
        if price<0 or price>100000000 or stock<0 or stock>100000: raise ApiError(400,'Price or inventory value is outside the allowed range.')
        return {'name':name,'category':category,'description':description,'emoji':emoji,'priceCents':price,'stock':stock}

def main():
    init_db(); port=int(os.environ.get('PORT','8000'))
    print(f'CholoKini is running at http://127.0.0.1:{port} (sandbox payments only)')
    ThreadingHTTPServer(('127.0.0.1',port),Handler).serve_forever()
if __name__=='__main__': main()
