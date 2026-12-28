package apiaware

const petstore = `
openapi: 3.0.3
info: {title: Pets, version: "1"}
servers:
  - url: https://{region}.example.com/{version}
    variables:
      region: {default: eu, enum: [eu, us]}
      version: {default: v1, enum: [v1, v2]}
  - url: /internal/
paths:
  /pets:
    parameters:
      - $ref: '#/components/parameters/Trace'
    get:
      parameters:
        - {name: limit, in: query, schema: {type: integer, minimum: 1, maximum: 100}}
        - {name: status, in: query, schema: {type: array, items: {type: string, enum: [available, sold]}, maxItems: 2}}
        - {name: ids, in: query, explode: false, schema: {type: array, items: {type: integer}}}
        - {name: since, in: query, schema: {type: string, format: date}}
        - {name: empty, in: query, allowEmptyValue: true, schema: {type: integer}}
        - {name: filter, in: query, content: {application/json: {schema: {type: object, additionalProperties: false, properties: {q: {type: string}}}}}}
        - {name: session, in: cookie, schema: {type: string, pattern: '^[a-f0-9]{8}$'}}
      responses: {'200': {description: ok}}
    post:
      requestBody: {$ref: '#/components/requestBodies/Pet'}
      responses: {'201': {description: ok}}
  /pets/mine:
    get:
      responses: {'200': {description: ok}}
  /pets/{petId}:
    parameters:
      - {name: petId, in: path, required: true, schema: {type: integer}}
    get:
      parameters:
        - {name: petId, in: path, required: true, schema: {type: integer, minimum: 1}}
        - {name: X-Tags, in: header, required: true, schema: {type: array, items: {type: string, maxLength: 3}}}
        - {name: Authorization, in: header, required: true, schema: {type: integer}}
      responses: {'200': {description: ok}}
    delete:
      responses: {'204': {description: gone}}
  /pets/{petId}/photo.{ext}:
    put:
      parameters:
        - {name: petId, in: path, required: true, schema: {type: integer}}
        - {name: ext, in: path, required: true, schema: {type: string, enum: [png, jpg]}}
      requestBody:
        content:
          image/*: {}
          multipart/form-data:
            schema:
              type: object
              required: [file]
              additionalProperties: false
              properties:
                file: {type: string, format: binary}
                more: {type: array, items: {type: string, format: binary}}
                width: {type: integer}
                meta: {type: object, properties: {a: {type: integer}}}
      responses: {'200': {description: ok}}
  /login:
    post:
      requestBody:
        required: true
        content:
          application/x-www-form-urlencoded:
            schema:
              type: object
              required: [user]
              properties:
                user: {type: string, minLength: 2}
                age: {type: integer}
                roles: {type: array, items: {type: string, enum: [a, b]}}
              additionalProperties: false
      responses: {'200': {description: ok}}
components:
  parameters:
    Trace: {name: X-Trace, in: header, schema: {type: string, format: uuid}}
  requestBodies:
    Pet:
      required: true
      content:
        application/json; charset=utf-8:
          schema: {$ref: '#/components/schemas/Pet'}
  securitySchemes:
    key: {type: apiKey, in: query, name: api_key}
  schemas:
    Pet:
      type: object
      required: [id, name]
      additionalProperties: false
      properties:
        id: {type: integer, readOnly: true}
        name: {type: string, minLength: 1, maxLength: 10}
        price: {type: number, exclusiveMinimum: true, minimum: 0, multipleOf: 0.01}
        nick: {type: string, nullable: true}
        kind:
          oneOf:
            - {type: object, required: [bark], properties: {bark: {type: boolean}}}
            - {type: object, required: [meow], properties: {meow: {type: integer}}}
        parent: {$ref: '#/components/schemas/Pet'}
        tags: {type: array, uniqueItems: true, items: {type: string}}
`
