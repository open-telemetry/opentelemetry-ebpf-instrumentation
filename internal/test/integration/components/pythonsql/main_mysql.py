from fastapi import FastAPI
import os
import uvicorn
import mysql.connector

app = FastAPI()

conn = None

@app.get("/query")
async def root():
    global conn
    if conn is None:
        conn = mysql.connector.connect(
            database="sakila",
            user="sakila",
            password="p_ssW0rd",
            host="sqlserver",
            port="3306"
        )

    cur = conn.cursor()
    cur.execute("SELECT * FROM actor WHERE actor_id=1")

    row = cur.fetchone()

    return row

@app.get("/argquery")
async def root():
    global conn
    if conn is None:
        conn = mysql.connector.connect(
            database="sakila",
            user="sakila",
            password="p_ssW0rd",
            host="sqlserver",
            port="3306"
        )

    cur = conn.cursor()
    cur.execute("SELECT * FROM actor WHERE actor_id=%s", [1])

    row = cur.fetchone()

    return row

def newconn_query(query, ssl_disabled):
    newconn = mysql.connector.connect(
        database="sakila",
        user="sakila",
        password="p_ssW0rd",
        host="sqlserver",
        port="3306",
        ssl_disabled=ssl_disabled
    )
    try:
        cur = newconn.cursor()
        cur.execute(query)
        row = cur.fetchone()
        cur.close()
    finally:
        newconn.close()

    return row

@app.get("/newconnquery")
async def newconnquery():
    return newconn_query("SELECT * FROM category WHERE category_id=1", ssl_disabled=True)

@app.get("/newconnquery_tls")
async def newconnquery_tls():
    return newconn_query("SELECT * FROM film WHERE film_id=1", ssl_disabled=False)

gCurr = None

@app.get("/prepquery")
async def root():
    global conn
    global gCurr
    if conn is None:
        conn = mysql.connector.connect(
            database="sakila",
            user="sakila",
            password="p_ssW0rd",
            host="sqlserver",
            port="3306"
        )

    if gCurr is None:
        gCurr = conn.cursor()
        gCurr.execute(
            "PREPARE my_actors FROM 'SELECT * FROM actor WHERE actor_id = ?'"
        )    

    gCurr.execute("EXECUTE my_actors USING @actor_id", {'actor_id': 1})

    row = gCurr.fetchone()

    return row

@app.get("/call")
async def call():
    global conn
    if conn is None:
        conn = mysql.connector.connect(
            database="sakila",
            user="sakila",
            password="p_ssW0rd",
            host="sqlserver",
            port="3306"
        )

    cur = conn.cursor()
    cur.execute("CALL film_in_stock(1, 1, @film_count)")
    rows = cur.fetchall()
    # a CALL ends with a status result, which must be read before the connection is reused
    while cur.nextset():
        pass
    cur.close()

    return rows

@app.get("/prepcall")
async def prepcall():
    newconn = mysql.connector.connect(
        database="sakila",
        user="sakila",
        password="p_ssW0rd",
        host="sqlserver",
        port="3306"
    )
    try:
        cur = newconn.cursor(prepared=True)
        cur.execute("CALL film_in_stock(%s, %s, @film_count)", (1, 1))
        rows = cur.fetchall()
    finally:
        newconn.close()

    return rows

@app.get("/callerror")
async def callerror():
    # A new connection, so that the failing CALL is its first recognizable statement.
    try:
        newconn_query("CALL missing_procedure()", ssl_disabled=True)
    except mysql.connector.ProgrammingError:
        pass

    return ""

@app.get("/showcreate")
async def showcreate():
    return newconn_query("SHOW CREATE TABLE actor", ssl_disabled=False)

@app.get("/bigquery")
async def bigquery():
    global conn
    if conn is None:
        conn = mysql.connector.connect(
            database="sakila",
            user="sakila",
            password="p_ssW0rd",
            host="sqlserver",
            port="3306"
        )

    # Build a SELECT query that is exactly 5000 bytes.
    ids = ", ".join(str(i) for i in range(1, 1000))
    query = f"SELECT * FROM actor WHERE actor_id IN ({ids})"
    query = query.ljust(5000)

    cur = conn.cursor()
    cur.execute(query)
    rows = cur.fetchall()

    return rows

@app.get("/error")
async def root():
    global conn
    if conn is None:
        conn = mysql.connector.connect(
            database="sakila",
            user="sakila",
            password="p_ssW0rd",
            host="sqlserver",
            port="3306"
        )

    cur = conn.cursor()
    try:
        cur.execute("SELECT * FROM obi.nonexisting")
    except Exception as e:
        conn.rollback()
    finally:
        cur.close()

    return ""

if __name__ == "__main__":
    print(f"Server running: port={8080} process_id={os.getpid()}")
    uvicorn.run(app, host="0.0.0.0", port=8080)
