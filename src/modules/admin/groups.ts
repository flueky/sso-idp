import type { FastifyInstance, FastifyReply, FastifyRequest } from 'fastify';
import {
  UserNotFoundError,
  listUsers,
  type User,
} from '../accounts/users.js';
import {
  addGroupMember,
  createGroup,
  deleteGroup,
  getGroupWithMembers,
  GroupConflictError,
  GroupMemberConflictError,
  GroupMemberNotFoundError,
  GroupNotFoundError,
  GroupValidationError,
  listGroups,
  removeGroupMember,
  updateGroup,
} from '../groups/service.js';
import {
  adminActor,
  bodyFields,
  createAdminContext,
  pathToken,
  queryString,
  renderAdminError,
  renderAdminPage,
  stringField,
  type AdminRouteDeps,
} from './views.js';

const VALIDATION_ERROR = '分组信息不合法，请检查后重试。';
const CONFLICT_ERROR = '分组名称已存在。';
const NOT_FOUND_ERROR = '分组不存在。';
const MEMBER_CONFLICT_ERROR = '用户已在分组中。';
const MEMBER_NOT_FOUND_ERROR = '用户不在该分组中。';
const USER_NOT_FOUND_ERROR = '用户不存在。';
const CONFIRM_ERROR = '请输入 DELETE 以确认删除。';

/** Explicit projections: group members are `User[]` carrying passwordHash, which must never be rendered. */
function safeMember(user: User) {
  return {
    id: user.id,
    email: user.email,
    displayName: user.displayName,
    status: user.status,
  };
}

function safeCandidate(user: User) {
  return {
    id: user.id,
    email: user.email,
    displayName: user.displayName,
  };
}

function groupErrorStatus(error: unknown): { status: number; message: string } | null {
  if (error instanceof GroupNotFoundError) return { status: 404, message: NOT_FOUND_ERROR };
  if (error instanceof GroupConflictError) return { status: 400, message: CONFLICT_ERROR };
  if (error instanceof GroupValidationError) return { status: 400, message: VALIDATION_ERROR };
  if (error instanceof GroupMemberConflictError) {
    return { status: 400, message: MEMBER_CONFLICT_ERROR };
  }
  if (error instanceof GroupMemberNotFoundError) {
    return { status: 404, message: MEMBER_NOT_FOUND_ERROR };
  }
  if (error instanceof UserNotFoundError) return { status: 400, message: USER_NOT_FOUND_ERROR };
  return null;
}

/** Registers the admin console group-management routes. All mutations are POSTs guarded by CSRF. */
export function registerAdminGroupRoutes(app: FastifyInstance, deps: AdminRouteDeps): void {
  const ctx = createAdminContext(deps);

  const renderList = (
    request: FastifyRequest,
    reply: FastifyReply,
    options: Record<string, unknown> = {},
  ): FastifyReply =>
    renderAdminPage(ctx, request, reply, 'admin/groups.ejs', {
      title: '分组管理',
      ...options,
    });

  const renderDetail = (
    request: FastifyRequest,
    reply: FastifyReply,
    options: Record<string, unknown>,
  ): FastifyReply =>
    renderAdminPage(ctx, request, reply, 'admin/group-detail.ejs', {
      title: '分组详情',
      ...options,
    });

  const renderGroupDetail = async (
    request: FastifyRequest,
    reply: FastifyReply,
    id: string,
    options: Record<string, unknown> = {},
  ): Promise<FastifyReply> => {
    const { group, members } = await getGroupWithMembers(ctx.pool, id);
    const candidates = await listUsers(ctx.pool, { pageSize: 100 });
    return renderDetail(request, reply, {
      mode: 'detail',
      group: {
        id: group.id,
        name: group.name,
        description: group.description,
        createdAt: group.createdAt.toISOString(),
      },
      members: members.map(safeMember),
      candidates: candidates.items.map(safeCandidate),
      ...options,
    });
  };

  const respondWithGroupError = (
    request: FastifyRequest,
    reply: FastifyReply,
    error: unknown,
  ): FastifyReply | null => {
    const mapped = groupErrorStatus(error);
    return mapped === null
      ? null
      : renderAdminError(ctx, request, reply, mapped.status, mapped.message);
  };

  app.get('/admin/groups', async (request, reply) => {
    const q = queryString(request, 'q');
    const groups = await listGroups(ctx.pool, q);
    return renderList(request, reply, {
      groups: groups.map((group) => ({
        id: group.id,
        name: group.name,
        description: group.description,
      })),
      q,
    });
  });

  app.get('/admin/groups/new', async (request, reply) => {
    return renderDetail(request, reply, {
      mode: 'new',
      group: null,
      members: [],
      candidates: [],
    });
  });

  app.post('/admin/groups/new', async (request, reply) => {
    const body = bodyFields(request);
    try {
      const group = await createGroup(
        ctx.pool,
        {
          name: stringField(body, 'name'),
          description: stringField(body, 'description'),
        },
        adminActor(request.adminSession!, request),
      );
      return reply.code(303).header('location', `/admin/groups/${group.id}`).send();
    } catch (error) {
      const response = respondWithGroupError(request, reply, error);
      if (response !== null) return response;
      throw error;
    }
  });

  app.get('/admin/groups/:id', async (request, reply) => {
    const id = pathToken(request, 'id');
    try {
      return await renderGroupDetail(request, reply, id);
    } catch (error) {
      const response = respondWithGroupError(request, reply, error);
      if (response !== null) return response;
      throw error;
    }
  });

  app.post('/admin/groups/:id', async (request, reply) => {
    const id = pathToken(request, 'id');
    const body = bodyFields(request);
    try {
      await updateGroup(
        ctx.pool,
        id,
        {
          name: stringField(body, 'name'),
          description: stringField(body, 'description'),
        },
        adminActor(request.adminSession!, request),
      );
    } catch (error) {
      const response = respondWithGroupError(request, reply, error);
      if (response !== null) return response;
      throw error;
    }
    return reply.code(303).header('location', `/admin/groups/${id}`).send();
  });

  app.get('/admin/groups/:id/delete', async (request, reply) => {
    const id = pathToken(request, 'id');
    try {
      const { group } = await getGroupWithMembers(ctx.pool, id);
      return renderAdminPage(ctx, request, reply, 'admin/confirm.ejs', {
        title: '删除分组',
        message: `即将删除分组 ${group.name}，其成员关系与相关应用授权会一并清除。`,
        formAction: `/admin/groups/${id}/delete`,
        backHref: `/admin/groups/${id}`,
        confirmValue: 'DELETE',
      });
    } catch (error) {
      const response = respondWithGroupError(request, reply, error);
      if (response !== null) return response;
      throw error;
    }
  });

  app.post('/admin/groups/:id/delete', async (request, reply) => {
    const id = pathToken(request, 'id');
    if (stringField(bodyFields(request), 'confirm') !== 'DELETE') {
      return renderAdminError(ctx, request, reply, 400, CONFIRM_ERROR);
    }
    try {
      await deleteGroup(ctx.pool, id, adminActor(request.adminSession!, request));
    } catch (error) {
      const response = respondWithGroupError(request, reply, error);
      if (response !== null) return response;
      throw error;
    }
    return reply.code(303).header('location', '/admin/groups').send();
  });

  app.post('/admin/groups/:id/members', async (request, reply) => {
    const id = pathToken(request, 'id');
    const userId = stringField(bodyFields(request), 'userId');
    try {
      await addGroupMember(ctx.pool, id, userId, adminActor(request.adminSession!, request));
    } catch (error) {
      const response = respondWithGroupError(request, reply, error);
      if (response !== null) return response;
      throw error;
    }
    return reply.code(303).header('location', `/admin/groups/${id}`).send();
  });

  app.post('/admin/groups/:id/members/:userId/delete', async (request, reply) => {
    const id = pathToken(request, 'id');
    const userId = pathToken(request, 'userId');
    try {
      await removeGroupMember(ctx.pool, id, userId, adminActor(request.adminSession!, request));
    } catch (error) {
      const response = respondWithGroupError(request, reply, error);
      if (response !== null) return response;
      throw error;
    }
    return reply.code(303).header('location', `/admin/groups/${id}`).send();
  });
}
