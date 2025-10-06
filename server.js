const express = require("express");
const fs = require("fs");
const path = require("path");
const cors = require("cors");
const jwt = require("jsonwebtoken");
const bcrypt = require("bcryptjs");

const app = express();
const PORT = process.env.PORT || 3001;
const HOST = "0.0.0.0";
const SECRET_KEY = process.env.JWT_SECRET || "your-secret-key-here";
const REFRESH_SECRET = process.env.JWT_REFRESH_SECRET || "your-refresh-secret";

const USERS_FILE = path.join(__dirname, "users.json");
const TODOS_FILE = path.join(__dirname, "todos.json");
const REFRESH_TOKENS_FILE = path.join(__dirname, "refresh-tokens.json");

[USERS_FILE, TODOS_FILE, REFRESH_TOKENS_FILE].forEach((file) => {
  if (!fs.existsSync(file)) fs.writeFileSync(file, "[]");
});

app.use(cors());
app.use(express.json());

const readData = (file) => {
  try {
    return JSON.parse(fs.readFileSync(file, "utf8"));
  } catch (err) {
    console.error(`Failed to read ${file}:`, err);
    return [];
  }
};

const writeData = (file, data) =>
  fs.writeFileSync(file, JSON.stringify(data, null, 2));

const normalizeDirectionToken = (value) => {
  if (typeof value !== "string") return undefined;
  switch (value.trim().toLowerCase()) {
    case "asc":
    case "ascending":
    case "old":
    case "oldest":
    case "oldfirst":
      return "asc";
    case "desc":
    case "descending":
    case "new":
    case "newest":
    case "newfirst":
      return "desc";
    default:
      return undefined;
  }
};

const getTodosSortConfig = (query) => {
  const { sort, sortOrder, sortBy, order } = query;
  const normalizedSort =
    typeof sort === "string" && sort.trim().length ? sort.trim() : undefined;

  let field =
    typeof sortBy === "string" && sortBy.trim().length ? sortBy.trim() : undefined;

  if (!field && normalizedSort) {
    const sortLower = normalizedSort.toLowerCase();
    if (!["oldfirst", "newfirst"].includes(sortLower)) {
      field = normalizedSort;
    }
  }

  if (!field) field = "createdAt";

  const direction =
    normalizeDirectionToken(order) ||
    normalizeDirectionToken(sortOrder) ||
    normalizeDirectionToken(sort) ||
    (field === "createdAt" ? "desc" : "asc");

  return { field, direction };
};

const sortTodos = (todos, { field, direction }) => {
  if (!Array.isArray(todos) || !field || !direction) return todos;

  return [...todos].sort((a, b) => {
    const valueA = a[field];
    const valueB = b[field];

    if (valueA === valueB) return 0;
    if (valueA === undefined) return direction === "asc" ? 1 : -1;
    if (valueB === undefined) return direction === "asc" ? -1 : 1;

    if (field === "createdAt") {
      const dateA = new Date(valueA).getTime();
      const dateB = new Date(valueB).getTime();

      if (!Number.isNaN(dateA) && !Number.isNaN(dateB)) {
        return direction === "asc" ? dateA - dateB : dateB - dateA;
      }
    }

    if (typeof valueA === "string" && typeof valueB === "string") {
      return direction === "asc"
        ? valueA.localeCompare(valueB)
        : valueB.localeCompare(valueA);
    }

    if (typeof valueA === "number" && typeof valueB === "number") {
      return direction === "asc" ? valueA - valueB : valueB - valueA;
    }

    const numA = Number(valueA);
    const numB = Number(valueB);

    if (!Number.isNaN(numA) && !Number.isNaN(numB)) {
      return direction === "asc" ? numA - numB : numB - numA;
    }

    const strA = String(valueA);
    const strB = String(valueB);

    return direction === "asc"
      ? strA.localeCompare(strB)
      : strB.localeCompare(strA);
  });
};

const generateTokens = (user) => {
  const accessToken = jwt.sign({ id: user.id, email: user.email }, SECRET_KEY, {
    expiresIn: "15m",
  });

  const refreshToken = jwt.sign({ id: user.id }, REFRESH_SECRET, {
    expiresIn: "7d",
  });

  return { accessToken, refreshToken };
};

const authenticate = (req, res, next) => {
  const token = req.headers.authorization?.split(" ")[1];
  if (!token) return res.status(401).json({ error: "Unauthorized" });

  try {
    req.user = jwt.verify(token, SECRET_KEY);
    next();
  } catch (err) {
    res.status(401).json({ error: "Invalid token" });
  }
};

app.post("/auth/login", async (req, res) => {
  const { email, password } = req.body;
  const users = readData(USERS_FILE);
  const user = users.find((u) => u.email === email);

  if (!user || !(await bcrypt.compare(password, user.password))) {
    return res.status(401).json({ error: "Invalid credentials" });
  }

  const tokens = generateTokens(user);

  const refreshTokens = readData(REFRESH_TOKENS_FILE);
  refreshTokens.push({ token: tokens.refreshToken, userId: user.id });
  writeData(REFRESH_TOKENS_FILE, refreshTokens);

  res.json(tokens);
});

app.post("/auth/refresh", (req, res) => {
  const { refreshToken } = req.body;
  if (!refreshToken)
    return res.status(401).json({ error: "Refresh token required" });

  const refreshTokens = readData(REFRESH_TOKENS_FILE);
  const storedToken = refreshTokens.find((t) => t.token === refreshToken);
  if (!storedToken)
    return res.status(403).json({ error: "Invalid refresh token" });

  try {
    const decoded = jwt.verify(refreshToken, REFRESH_SECRET);
    const users = readData(USERS_FILE);
    const user = users.find((u) => u.id === decoded.id);

    if (!user) return res.status(404).json({ error: "User not found" });

    writeData(
      REFRESH_TOKENS_FILE,
      refreshTokens.filter((t) => t.token !== refreshToken)
    );

    const tokens = generateTokens(user);

    const updatedRefreshTokens = readData(REFRESH_TOKENS_FILE);
    updatedRefreshTokens.push({ token: tokens.refreshToken, userId: user.id });
    writeData(REFRESH_TOKENS_FILE, updatedRefreshTokens);

    res.json(tokens);
  } catch (err) {
    res.status(403).json({ error: "Invalid refresh token" });
  }
});

app.post("/auth/register", async (req, res) => {
  const { email, password, age } = req.body;
  if (!email || !password) {
    return res.status(400).json({ error: "Email and password required" });
  }

  const users = readData(USERS_FILE);
  if (users.some((u) => u.email === email)) {
    return res.status(400).json({ error: "User already exists" });
  }

  const hashedPassword = await bcrypt.hash(password, 10);
  const newUser = {
    id: Date.now(),
    email,
    password: hashedPassword,
    age: age || null,
    createdAt: new Date().toISOString(),
  };

  users.push(newUser);
  writeData(USERS_FILE, users);

  const tokens = generateTokens(newUser);

  const refreshTokens = readData(REFRESH_TOKENS_FILE);
  refreshTokens.push({ token: tokens.refreshToken, userId: newUser.id });
  writeData(REFRESH_TOKENS_FILE, refreshTokens);

  res.json(tokens);
});

app.get("/auth/me", authenticate, (req, res) => {
  const users = readData(USERS_FILE);
  const user = users.find((u) => u.id === req.user.id);

  if (!user) return res.status(404).json({ error: "User not found" });

  const { password, ...userData } = user;
  res.json({
    ...userData,
    age: user.age || null,
  });
});

app.post("/auth/change-password", authenticate, async (req, res) => {
  const { oldPassword, newPassword } = req.body;
  if (!oldPassword || !newPassword) {
    return res.status(400).json({ error: "Both passwords are required" });
  }

  const users = readData(USERS_FILE);
  const userIndex = users.findIndex((u) => u.id === req.user.id);

  if (userIndex === -1)
    return res.status(404).json({ error: "User not found" });

  const user = users[userIndex];

  if (!(await bcrypt.compare(oldPassword, user.password))) {
    return res.status(401).json({ error: "Invalid old password" });
  }

  const hashedPassword = await bcrypt.hash(newPassword, 10);
  users[userIndex].password = hashedPassword;
  writeData(USERS_FILE, users);

  let refreshTokens = readData(REFRESH_TOKENS_FILE);
  refreshTokens = refreshTokens.filter((t) => t.userId !== user.id);
  writeData(REFRESH_TOKENS_FILE, refreshTokens);

  res.json({ success: true, message: "Password changed successfully" });
});

app.use("/todos", authenticate);

app.get("/todos", (req, res) => {
  const { page = 1, limit = 10, filter = "all" } = req.query;
  const pageNumber = Math.max(parseInt(page, 10) || 1, 1);
  const limitNumber = Math.max(parseInt(limit, 10) || 10, 1);

  let todos = readData(TODOS_FILE).filter((todo) => todo.userId === req.user.id);

  switch (filter) {
    case "completed":
      todos = todos.filter((todo) => todo.completed);
      break;
    case "active":
      todos = todos.filter((todo) => !todo.completed);
      break;
  }

  const sortConfig = getTodosSortConfig(req.query);
  todos = sortTodos(todos, sortConfig);

  const startIndex = (pageNumber - 1) * limitNumber;
  const endIndex = startIndex + limitNumber;
  const paginatedTodos = todos.slice(startIndex, endIndex);

  res.json({
    data: paginatedTodos,
    total: todos.length,
    page: pageNumber,
    limit: limitNumber,
    totalPages: Math.ceil(todos.length / limitNumber),
  });
});

app.post("/todos", (req, res) => {
  const { text } = req.body;
  if (!text) {
    return res.status(400).json({ error: "Text is required" });
  }

  const todos = readData(TODOS_FILE);
  const newTodo = {
    id: Date.now(),
    text,
    completed: false,
    createdAt: new Date().toISOString(),
    userId: req.user.id,
  };

  todos.unshift(newTodo);
  writeData(TODOS_FILE, todos);

  res.status(201).json(newTodo);
});

app.put("/todos/:id", (req, res) => {
  const { id } = req.params;
  const { text, completed } = req.body;

  const todos = readData(TODOS_FILE);
  const todoIndex = todos.findIndex(
    (t) => t.id === parseInt(id, 10) && t.userId === req.user.id
  );

  if (todoIndex === -1) {
    return res.status(404).json({ error: "Todo not found" });
  }

  if (text !== undefined) todos[todoIndex].text = text;
  if (completed !== undefined) todos[todoIndex].completed = completed;

  writeData(TODOS_FILE, todos);
  res.json(todos[todoIndex]);
});

app.delete("/todos/:id", (req, res) => {
  const { id } = req.params;

  const todos = readData(TODOS_FILE);
  const todoIndex = todos.findIndex(
    (t) => t.id === parseInt(id, 10) && t.userId === req.user.id
  );

  if (todoIndex === -1) {
    return res.status(404).json({ error: "Todo not found" });
  }

  const deletedTodo = todos.splice(todoIndex, 1);
  writeData(TODOS_FILE, todos);

  res.json(deletedTodo[0]);
});

app.patch("/todos/:id/toggle", (req, res) => {
  const { id } = req.params;

  const todos = readData(TODOS_FILE);
  const todoIndex = todos.findIndex(
    (t) => t.id === parseInt(id, 10) && t.userId === req.user.id
  );

  if (todoIndex === -1) {
    return res.status(404).json({ error: "Todo not found" });
  }

  todos[todoIndex].completed = !todos[todoIndex].completed;
  writeData(TODOS_FILE, todos);

  res.json(todos[todoIndex]);
});

app.listen(PORT, HOST, () => {
  console.log(`Auth API server running on http://${HOST}:${PORT}`);
});
