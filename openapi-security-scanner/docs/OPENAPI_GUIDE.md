# OpenAPI Specification Generation Guide

For your portfolio and interview preparation, here's everything you need to know about generating secure OpenAPI specifications.

## What is OpenAPI?

OpenAPI (formerly Swagger) is a specification for describing REST APIs. It enables:
- Automatic documentation generation
- Client/server code generation
- API testing and validation
- Security analysis

Current version: **3.0.3** (3.1.0 also available)

## Essential Components

### 1. Basic Structure

```yaml
openapi: 3.0.3
info:
  title: Your API Name
  version: 1.0.0
  description: Brief description
  contact:
    name: API Support
    url: https://support.example.com
  license:
    name: MIT

servers:
  - url: https://api.example.com/v1
    description: Production
  - url: https://staging.example.com/v1
    description: Staging

paths:
  # Endpoints defined here

components:
  # Reusable schemas, security schemes, etc.
```

### 2. Defining Paths (Endpoints)

```yaml
paths:
  /users:
    get:
      summary: List users
      description: |
        Retrieve all users with pagination.
        Requires read:users scope.
      operationId: listUsers
      tags:
        - Users
      parameters:
        - name: page
          in: query
          schema:
            type: integer
            minimum: 1
            default: 1
        - name: limit
          in: query
          schema:
            type: integer
            minimum: 1
            maximum: 100
            default: 20
      responses:
        '200':
          description: Success
          content:
            application/json:
              schema:
                $ref: '#/components/schemas/UserList'
        '401':
          $ref: '#/components/responses/Unauthorized'
        '403':
          $ref: '#/components/responses/Forbidden'
      security:
        - oauth2: [read:users]
    
    post:
      summary: Create user
      operationId: createUser
      tags:
        - Users
      requestBody:
        required: true
        content:
          application/json:
            schema:
              $ref: '#/components/schemas/UserCreateRequest'
      responses:
        '201':
          description: User created
          content:
            application/json:
              schema:
                $ref: '#/components/schemas/User'
        '400':
          $ref: '#/components/responses/BadRequest'
      security:
        - oauth2: [write:users, admin]
```

### 3. Request/Response Validation

**Always define schemas with constraints:**

```yaml
components:
  schemas:
    User:
      type: object
      required:
        - id
        - username
        - email
      properties:
        id:
          type: string
          format: uuid
          description: Unique identifier
        username:
          type: string
          minLength: 3
          maxLength: 50
          pattern: '^[a-zA-Z0-9_-]+$'
          description: Username (alphanumeric, dash, underscore)
        email:
          type: string
          format: email
          description: Email address
        createdAt:
          type: string
          format: date-time
          description: Creation timestamp
      additionalProperties: false  # Prevent mass assignment
    
    UserCreateRequest:
      type: object
      required:
        - username
        - email
        - password
      properties:
        username:
          type: string
          minLength: 3
          maxLength: 50
        email:
          type: string
          format: email
        password:
          type: string
          minLength: 12
          pattern: '^(?=.*[A-Za-z])(?=.*\d)(?=.*[@$!%*#?&])[A-Za-z\d@$!%*#?&]{12,}$'
          description: Min 12 chars, letters, numbers, special chars required
      additionalProperties: false
```

### 4. Security Schemes

**OAuth 2.0 (Recommended):**

```yaml
components:
  securitySchemes:
    oauth2:
      type: oauth2
      flows:
        implicit:
          authorizationUrl: https://auth.example.com/oauth/authorize
          scopes:
            read:users: Read user data
            write:users: Modify user data
            admin: Admin operations
        authorizationCode:
          authorizationUrl: https://auth.example.com/oauth/authorize
          tokenUrl: https://auth.example.com/oauth/token
          scopes:
            read:users: Read user data
            write:users: Modify user data
            admin: Admin operations
```

**API Key (Use with HTTPS only):**

```yaml
components:
  securitySchemes:
    apiKey:
      type: apiKey
      in: header
      name: X-API-Key
      description: API Key authentication
```

**Bearer Token (JWT):**

```yaml
components:
  securitySchemes:
    bearerAuth:
      type: http
      scheme: bearer
      bearerFormat: JWT
      description: JWT Bearer token
```

### 5. Error Responses (Reusable)

```yaml
components:
  responses:
    BadRequest:
      description: Bad request - Invalid input
      content:
        application/json:
          schema:
            $ref: '#/components/schemas/Error'
    
    Unauthorized:
      description: Unauthorized - Authentication required
      content:
        application/json:
          schema:
            $ref: '#/components/schemas/Error'
    
    Forbidden:
      description: Forbidden - Insufficient permissions
      content:
        application/json:
          schema:
            $ref: '#/components/schemas/Error'
    
    NotFound:
      description: Not found
      content:
        application/json:
          schema:
            $ref: '#/components/schemas/Error'
    
    RateLimited:
      description: Rate limit exceeded
      content:
        application/json:
          schema:
            $ref: '#/components/schemas/Error'

  schemas:
    Error:
      type: object
      required:
        - code
        - message
      properties:
        code:
          type: string
          description: Error code
        message:
          type: string
          description: Human-readable error message
        details:
          type: object
          description: Additional error details
```

### 6. Rate Limiting & Throttling

```yaml
paths:
  /api/resource:
    get:
      summary: Get resource
      description: |
        Returns a resource.
        
        **Rate Limiting:**
        - 100 requests per minute for standard tier
        - 1000 requests per minute for premium tier
        
        Rate limit headers:
        - X-RateLimit-Limit: 100
        - X-RateLimit-Remaining: 99
        - X-RateLimit-Reset: 1609459200
      responses:
        '200':
          description: Success
          headers:
            X-RateLimit-Limit:
              schema:
                type: integer
              description: Rate limit ceiling
            X-RateLimit-Remaining:
              schema:
                type: integer
              description: Remaining requests
            X-RateLimit-Reset:
              schema:
                type: integer
              description: Unix timestamp when limit resets
        '429':
          $ref: '#/components/responses/RateLimited'
```

## Security Best Practices

### ✅ DO:

1. **Always use HTTPS**
   ```yaml
   servers:
     - url: https://api.example.com
   ```

2. **Require authentication on sensitive operations**
   ```yaml
   security:
     - oauth2: [write:users]
   ```

3. **Validate all inputs**
   ```yaml
   parameters:
     - schema:
         type: integer
         minimum: 1
         maximum: 100
   ```

4. **Define error responses**
   ```yaml
   responses:
     '401':
       description: Unauthorized
   ```

5. **Use specific paths with ID validation**
   ```yaml
   /users/{userId}:
     get:
       parameters:
         - name: userId
           in: path
           schema:
             type: string
             format: uuid
   ```

### ❌ DON'T:

1. **Don't expose sensitive data in responses**
   ```yaml
   # Bad:
   properties:
     password: {type: string}
     ssn: {type: string}
   ```

2. **Don't use unencrypted protocols**
   ```yaml
   # Bad:
   servers:
     - url: http://api.example.com
   ```

3. **Don't skip authentication on operations**
   ```yaml
   # Bad:
   security: []  # Explicitly disabled
   ```

4. **Don't accept unrestricted request bodies**
   ```yaml
   # Bad:
   requestBody:
     content:
       application/json: {}  # No schema!
   ```

5. **Don't allow mass assignment**
   ```yaml
   # Bad:
   additionalProperties: true  # Allows extra fields
   ```

## Common API Patterns

### Paginated List Endpoint

```yaml
/items:
  get:
    parameters:
      - name: page
        in: query
        schema: {type: integer, minimum: 1, default: 1}
      - name: limit
        in: query
        schema: {type: integer, minimum: 1, maximum: 100, default: 20}
    responses:
      '200':
        description: Paginated list
        content:
          application/json:
            schema:
              type: object
              properties:
                data:
                  type: array
                  items:
                    $ref: '#/components/schemas/Item'
                pagination:
                  type: object
                  properties:
                    total: {type: integer}
                    page: {type: integer}
                    limit: {type: integer}
```

### CRUD Operations

```yaml
paths:
  /items:
    get:
      summary: List items
      security:
        - oauth2: [read:items]
    post:
      summary: Create item
      security:
        - oauth2: [write:items]
  
  /items/{itemId}:
    get:
      summary: Get item
      security:
        - oauth2: [read:items]
    put:
      summary: Update item
      security:
        - oauth2: [write:items]
    delete:
      summary: Delete item
      security:
        - oauth2: [admin]
```

### Filter/Search Endpoint

```yaml
/items/search:
  get:
    parameters:
      - name: q
        in: query
        schema:
          type: string
          minLength: 1
          maxLength: 255
      - name: category
        in: query
        schema:
          type: string
          enum: [electronics, books, clothing]
      - name: priceMin
        in: query
        schema:
          type: number
          minimum: 0
      - name: priceMax
        in: query
        schema:
          type: number
          minimum: 0
    responses:
      '200':
        description: Search results
```

## Tools for Spec Generation

1. **Swagger Editor** - https://editor.swagger.io
2. **Stoplight Studio** - Visual editor
3. **OpenAPI Generator** - Code generation
4. **Postman** - Generate from collections
5. **ReDoc** - Beautiful documentation

## Interview Talking Points

When discussing OpenAPI specs in interviews:

1. **"OpenAPI enables contract-first API design"** - Define behavior before coding
2. **"It's language-agnostic"** - Works with any technology stack
3. **"Supports security through scopes and schemes"** - OAuth2, API Keys, etc.
4. **"Enables automated security scanning"** - Like this tool!
5. **"Improves API versioning"** - Clear versioning strategy
6. **"Facilitates API testing"** - Automated test generation
7. **"Documentation always in sync"** - Single source of truth

---

**Master OpenAPI specs → Master API design → Master API security!** 🚀
